# F02 G4 受保护进程分派与子进程等待

2026-12-20，基线 `1508a7a955540b52eb1d7f7c820678156295eb67` 的本地并行工作树。诊断对象为 `g4.linux_vm_process_semantics_incomplete`。十种操作都能分类。后续已为[签名静态双进程](f02-linux-derivation-20261220.md)接入普通 Linux 同角色 fork 和共享根 vfork。完整 L2 兼容验收保持开放。

## 路由与权限

原规则只扫描 [VM 的 Call](../../crates/kernel-core/src/security/linux_vm.rs)，因此无法识别独立的进程、信号或 FD 后端。[受保护入口](../../kernel/src/arch/aarch64/production/signed_business/task_services.rs)在已有签名原生所有者时调用 [runtime_syscall](../../kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime.rs)。该函数先验证停止上下文的身份、根与 SVC，再经既有动态路由以及静态沙箱准入。通过后，[decode_process_call](../../crates/posix/src/process_identity.rs)只读取调用号与第一个参数，原始寄存器由选定的后端解释。普通 VM 调用继续走独立的 VM 分派。默认编入 Linux 兼容能力后，原生进程仍须持有独立签名和授权。

| AArch64 入口 | 实际处理 | 限定 |
| --- | --- | --- |
| `220` 线程 clone | `classify_clone` → `runtime_clone` | 既有线程配额、栈、TLS、TID、同根上下文和 D01/D02 流程保持生效 |
| `220` + `SIGCHLD` | 分类为 Fork，按独立授权复制静态可写页、栈和 FD 表 | 缺少同角色授权时返回 `EPERM`。不能复用 Zygote → Renderer 许可 |
| `220` + `CLONE_VM \| CLONE_VFORK \| SIGCHLD` | 分类为 Vfork，借用父根并暂停调用线程，子进程退出或成功 exec 后恢复 | 缺少独立授权时返回 `EOPNOTSUPP`。失败的 exec 保持共享 |
| `221` execve | `runtime_exec` | 受限的自身可执行映像、参数及环境快照、描述符替换和按额度继续 |
| `260` wait4 | `runtime_wait4`、`runtime_wake` 和 arena 等待 | 限定本父进程的子进程、选项 0 或 WNOHANG、空 rusage 指针，检查代次、状态写回和单次回收 |
| `129` kill、`130` tkill、`131` tgkill | `runtime_send_signal` | 原始调用号保留，按受保护身份限制目标与发送者 |
| `134` rt_sigaction | `runtime_signal_state` | 逐进程动作表，处理器和返回跳板沿用原有检查 |
| `98` futex | `runtime_futex` | 复用现有地址、页代次、超时和唤醒机制 |
| `63` read 和 `64` write | `runtime_pipe_io` 或配置允许时的 `runtime_ipc_call` | 保留原描述符方向、租约、套接字和等待判定 |

原有 [CYXOWNR1 签名规则](../../crates/kernel-core/src/security/startup_catalog_v0199/native_owner.rs)与[组签名规则](../../crates/kernel-core/src/security/startup_catalog_v0199/native_owner/group_policy.rs)仅允许 Browser → Zygote / Network / Graphics 及 Zygote → Renderer。分派层没有把普通 fork 转成签名角色启动，也未新增 AArch64 专用 fork 号。畸形 clone 标志返回 `EINVAL`，已知但不支持的组合返回 `EOPNOTSUPP`。没有原生所有者或未授予调用的配置仍执行各自拒绝规则。

## 复现与修复

修复前，所有 `220` 都进入线程处理器。致命信号在退出时被转换成 `128 + signal`，随后直接等待、挂起等待和 arena 等待都按普通退出编码。实测 `SIGSEGV` 在直接与 arena 路径写回 `00 8b 00 00`，和显式 `exit(139)` 混淆。

现在仅在实际选择致命处置时记录所属进程的信号，覆盖普通交付及管道复制忙时的优先退出。原生终止记录保持原值。写回时仅匹配实际终止记录的信号原因，`SIGSEGV` 产生 `0b 00 00 00`，普通 `exit(139)` 仍为 `00 8b 00 00`。暂时不能写回时保留终止记录，arena 在等待提交、历史确认且槽回收时清除原因。由独立清理错误取代的退出码沿用原有错误。此处未把其他数值为 139 的故障路径推断为真实信号。

## 验证记录

- 首轮宿主行为复现共 7 项，4 项检出旧错误。复现记录包含把非线程 clone 送到线程后端、致命处置原因丢失、普通等待与 arena 等待错误写回、管道复制忙时的致命信号遗漏。另存新增解码接口落盘前的编译失败，和上述行为失败分开统计。
- [POSIX 用例](../../crates/posix/tests/process_identity.rs)共 22 项通过，覆盖 10 种操作、相邻 VM 号、未签发的其他号、非法标志和超宽寄存器。线程、进程与描述符宿主回归先跑 30 项，全通过。
- [联合测试](../../tests/host/native_futex_requeue_signal_harness.rs.in)经过真实分派、信号选择、清理与 wait4 写回，以 D01/D02 终止凭据发布和宿主内存为明确替代边界。分别检查 `kill(pid, 0)`、不允许的跨进程 `tgkill`、`SIGSEGV` 和 `exit(139)`。另以真实 POSIX 管道检查读写方向和租约释放。
- [信号与分派负控](../../tests/host/test_native_wait_sigreturn.py)将 vfork 错转线程或跳过沙箱，两次均触发指定断言。[等待与 FD 负控](../../tests/host/test_native_futex_requeue_signal.py)去掉信号状态、反转读写方向或丢弃首次复制重试，指定用例均因行为不符而失败。旧负控全部保留。
- 与按签名包选择的 `cyxia_linux_process` 条件同步，原生、动态及等待宿主夹具继续传入原 Cargo feature，并同时显式选择真实包配置。修复前，唤醒测试未选中 Linux 分支，动态退出夹具的信号类型也为错误的 `u8`。现已对齐生产定义的 `u32`。arena 回收夹具补齐进程终止信号字段，继续执行原有回收和四个变异用例。

最终回归中，41 个原生和动态运行时模块共运行 248 项，247 项通过。macOS 无 `/proc`，`test_native_dynamic_sdk_ci` 原有的 Linux 进程组探测按其平台条件跳过。另 11 个兼容性、退出与回收模块共 90 项通过。两组互不重叠，不再叠加前述 30 项子集。首次扩展运行缺少 `ld.lld`，在临时目录用 Rust 工具链自带的 `rust-lld` 提供该名称，重新运行了全部 41 个模块。

以下命令在工作树中运行。临时目录 `$T` 与其他并行任务隔离。宿主环境需能通过 PATH 找到支持 AArch64 的 clang 与 ld.lld。

```sh
git cyx-run cargo test --offline --locked --target-dir "$T/target" -p cyxia-posix \
  --features native-owner-trial --test process_identity
git cyx-run env TMPDIR="$T" CARGO_TARGET_DIR="$T/target" python3 -B -m unittest -v \
  tests/host/test_native_owner_*.py tests/host/test_native_dynamic_*.py \
  tests.host.test_native_wait_resolution tests.host.test_native_futex_requeue_signal \
  tests.host.test_native_wait_sigreturn tests.host.test_native_signal_restart \
  tests.host.test_native_wait_signal_mask tests.host.test_native_arena_lifecycle \
  tests.host.test_native_arena_history tests.host.test_native_exec_environment
git cyx-run env TMPDIR="$T" CARGO_TARGET_DIR="$T/target" python3 -B -m unittest -v \
  tests.host.test_linux_process_fixture tests.host.test_linux_process_native_ci \
  tests.host.test_linux_process_owner tests.host.test_linux_thread_fixture \
  tests.host.test_native_arena_exit tests.host.test_native_arena_exit_budget \
  tests.host.test_native_arena_recovery tests.host.test_native_arena_sandbox \
  tests.host.test_native_fork_drain tests.host.test_native_legacy_drain tests.host.test_child_exit_custody
```

## 管道首次复制与实际描述符

三进程样本首轮在 Renderer 第 11 阶段退出。该阶段只有 `write(1, byte, 1)` 及长度断言。Zygote 的等待观察到异常子进程状态，Browser 保持读等待。停止观测给出 `last_x19=11`，代表断言阶段。该值本身不能证明返回的 errno。另行运行的 36 秒 QEMU CPU 地址过滤诊断未采集到这一调用点。

非 IPC 配置下，先前在取得描述符租约前就访问用户地址。宿主注入临时内存窗口冲突时，首次读写、取消或撤销、非阻塞读取三个既有 IPC 断言在普通配置全部返回 `Rejected(-11)`，丢失请求。现在所有获准使用该原生管道后端的配置均先执行 [lease_pipe](../../crates/posix/src/native_process.rs)，验证调用者实际 FD 表、对象类型和读写方向，然后复用原有 `CopyInput`、`Waiting`、`Deliver` 和 `Release` 状态。临时失败丢弃未完成的输入前缀，保留受保护的原始地址、长度和打开文件描述，等待下一次调度额度。非阻塞管道本身没有数据时仍返回 `EAGAIN`。一个直接的回归用例在第一次写入暂时失败后关闭原 FD，再续跑并读取数据，要求只写一次、读完即 EOF、所有租约归零。

## QEMU 证据与限制

本地使用 `aarch64-unknown-none-softfloat`、项目固定的 QEMU 10.2.2（上游 `f8ed81651e61d9c2166df6121ce2af0f44f06b3e`，应用 `cyxia-per-vcpu-pmu.patch` 和 `cyxia-mttcg-cntpct.patch`），二进制 SHA-256 为 `94f258d4beff561841bf15bf344e375db7355395702100cb83448d609435fae9`。每个场景使用独立公开测试目录，控制面关闭。先由 [native_owner_native_ci.py](../../tools/native_owner_native_ci.py) 的 `prepare` 创建测试输入，执行 unsigned 和 signed 两次构建，中间使用公开测试身份签名生命周期。检查 `checked_build`、`check_rebuild`、`validate_inputs`，按 60 秒原预算执行 `guest`。成功样本再通过 `verify-report` 和 `check_run`。本次为本地并行工作树诊断，未取得正式生产签名、目标硬件或远程 CI 验收结果。

首次复制修复前，`runtime-thread` 镜像首轮因 `V020_SIGNED_RESIDENT_DEADLINE` 超时 1.26 ms 进入 `SECURE_DEGRADED`，同一镜像独立重测通过。两轮数据均保留。随后 `runtime-arena` 三个角色均进入，Renderer 的第 11 阶段断言未满足，60 秒后超时。宿主已独立复现并修复首次复制冲突，无法仅凭这次 QEMU 断言断定原始返回值。

首次复制修复后，两组都在新的测试目录中重建、签名，并于 22:28:30–22:28:58 串行运行。两次构建之间，各自的用户 ELF、签名策略、原生运行时授权清单和签名逐字节相同。两组均未启用 `v0303-native-ipc-trial`，使用原有非 IPC 配置验证。下表保留最终本地 ELF 的 SHA-256。

| 场景 | 实测结果 | 内核 SHA-256 |
| --- | --- | --- |
| `runtime-arena` | 通过。3 个不同地址空间均进入并回收，等待成功 2 次，读写各 1 字节，退出错误汇总为 0 | `c5f29de94de5adc05be21e559085e26abba6cb4218a0c42cdddcfe60fc30ac17` |
| `runtime-thread` | 通过。clone、exec、clear_tid 各 1 次，futex 等待及唤醒各 3 次，回收 1 个子线程 | `59cc7f89e04a6ccca333b8d60135b922ea190292c9ebdafe24490f6634d966cd` |

两个最终样本均报告退出码、存活 VM 页、保留额度、存活 OFD 引用、未完成等待、身份拒绝计数均为 0。串口分别收到 58、54 帧，丢失、损坏及未完成字节均为 0。两组使用原有测试程序，信号终止与普通退出同码的区别由独立宿主用例验证，未纳入这两份 QEMU 成功判据。

## 证据与回退

本地证据位于工作区 `tmp/f02-diag-six-20261220/4/`。`red.log`、`pipe-red.log`、`green.log`、`extended.log`、`baseline.log` 保留中间失败，`final-posix.log`、`after-io-host.log`、`baseline-final.log` 为最终回归。两组最终原始报告及独立复核结果位于 `after-io/{runtime-arena,runtime-thread}/standard/{run.json,verified.json}`，`recheck.json` 汇总镜像、结果与日志摘要。构建和复查脚本位于 `after-io/`。

若需撤回本分项，先核对 `task4-hashes.json` 的变更后摘要与当前文件是否相同，再对本目录中的 `task4.diff` 执行 `git apply --check --reverse`。该差异以本轮开始时的实际文件为基准，保留了更早交付和其他并行任务的修改。撤回前还需与分派检查和文档维护者同步，避免验收条件指向已撤回的实现。
