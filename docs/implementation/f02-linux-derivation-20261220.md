# F02 同角色 Linux fork 与 vfork

2026-12-20，基于 `f927da29`。本次覆盖 [F02 进程派生](../design/v0.30.3/分册/F02_CPU调度与进程管理.md) 与 [LA-T03](../design/v0.30.3/分册/F15_验证验收与工程交付.md) 的签名静态双进程场景。Linux ABI 按 F04 默认开启，创建同角色进程还需要签名授权。

## 启用条件

使用 AArch64 的 `v0303-native-owner-trial`、静态自包含 PIE、签名任务服务与专用的 [CYXOWNR2 清单](../../crates/kernel-core/src/security/startup_catalog_v0199/native_owner.rs)。这个配置有两个进程槽和两个上下文，每进程一个线程。一个任务组只预建一个独立子进程根，退出后该根退役，不能重用旧 PID 或 ASID。再次申请子进程返回 `EAGAIN`。动态运行时、并行组、多线程派生、通用文件描述符和写时复制尚未覆盖。

清单仍为 128 字节，magic 为 `CYXOWNR2`，版本为 2。签名域为 `CYX/STARTUP-NATIVE-OWNER-TRIAL/v2`，依次绑定配置、程序包和清单摘要。偏移 28 的小端 u32 只接受 1（fork）、2（vfork）或 3（两项），不授予角色启动边。偏移 82 起全部为零。旧 `CYXOWNR1` 和 `CYXGRP01` 的布局、签名域和角色权限保持原样。两种新权限互不替代。原 VM 试验在启动时安装两个专用 FD，分别指向映像快照和共享内存。新配置只使用进程实际建立的管道 FD 表，启动时不注入这两个试验对象。测试目录可用 [签名工具](../../tools/native_owner_runtime_fixture.py) 的 `--linux-derivation fork`、`vfork` 或 `both`，工具仅接受公开测试信任根。

## 运行语义

[受保护入口](../../kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime.rs)先核对任务、根、SVC 和沙箱，再按 AArch64 系统调用 220 的标志分类。[派生许可](../../crates/kernel-core/src/security/inheritance_matrix.rs)要求父子身份不同、代次一致、签名角色不变和对应权限。原有浏览器启动接口不能消费同角色派生权限。

| 调用 | 内存与调度 | 返回和回收 |
| --- | --- | --- |
| `clone(SIGCHLD, 0)` | [普通 fork](../../kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime/linux_fork.rs)复制停止上下文，在独立子根上分批复制可写映像和栈，每个调度额度最多检查两页 | 子进程得到 0，父进程在 D02 准入和调度释放后得到 PID。缺少该授权返回 `EPERM` |
| `clone(CLONE_VM \| CLONE_VFORK \| SIGCHLD, 0)` | [vfork](../../kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime/vfork.rs)让独立子进程借用调用者页表。调用线程保持暂停，待处理信号不触发父线程调度 | 失败的 exec 保持共享。成功 exec 在新根上完成映像、FD 和身份切换后返回 PID。直接退出等调度移除和 D02 终态确认。缺少该能力返回 `EOPNOTSUPP` |

两条路径都检查 JIT 义务，复制管道 FD 表，独立保存描述符标志，共享实际打开文件描述的引用和状态。退出发送 `SIGCHLD`，`wait4` 消费一次终态。普通 fork 仅复制固定页。启动签发的未映射保留帧继续计入父进程回收账本，活动映射、未结 VM 事务或额外物理占用会阻止复制。共享根期间子进程使用原地址空间，成功 exec 仅支持已签名自身映像 `/proc/self/exe`。

## 验证方法

[原生 CI](../../.github/workflows/native-owner-executors.yml)使用[独立来宾程序](../../tools/fixtures/v0303-native-runtime-linux-derivation.S)的三个构建，每个构建先尝试未获授权的另一种派生。判定器校验所签程序、调用序列、父子分支、管道字节数、子进程退休和资源清零。各样本要求父子 PID 关系正确、子进程退出码为 37、第二次等待返回 `ECHILD`，并检查 FD 标志独立、OFD 状态共享。

- `runtime-linux-fork` 检查父进程保留原始值 33，子进程在自己的页中写入 44。
- `runtime-vfork` 检查子进程对不存在映像的 exec 失败后仍可写入 44，父调用线程在返回时已能读到该值。
- `runtime-vfork-exec` 检查新映像得到初始数据页。新程序必须读到恢复后的父进程发来的字节才能退出。父进程仍看到 44，新映像的写入不会回流。

宿主复核可在仓库根目录运行以下命令。

```sh
cargo test --locked --offline -p cyxia-kernel-core --features v0303-group-arena-trial --lib native_owner
cargo test --locked --offline -p cyxia-posix --features native-owner-trial --test native_process --test process_identity
PYTHONPATH=tools:tests/host:. python3 -B -m unittest tests.host.test_native_owner_fork_staging \
  tests.host.test_native_vfork tests.host.test_native_owner_runtime_lifecycle \
  tests.host.test_native_wait_sigreturn tests.host.test_native_owner_runtime_fixture \
  tests.host.test_native_owner_native_ci tests.host.test_f02_linux_default
```

## 诊断记录

普通 fork 首次冷启动在执行测试程序前遇到 `V020_SIGNED_RESIDENT_DEADLINE`，超期 623,008 ns。静默复测及下一次构建均停在第三个断言阶段，进程请求号和启动计数都为零。宿主复现了启动时已预留一个未映射帧导致的 `-95`。仅区分这个帧后，来宾仍在同一阶段失败。

独立诊断镜像记录到 `EOPNOTSUPP`，回收账本计数为 3，虚拟保留为 0。三项分别是一个未映射预留帧、一个快照来源和一个尚未分配页面的共享对象。后两项来自原 VM 试验自动导入的 FD3 和 FD4。签名双进程配置取消这两项隐式导入，其他配置保留原行为。复制前仍检查预留帧完整且未映射，并拒绝额外页、未结事务和虚拟保留。实际回收时仍须全部清零。

原始启动超期单独记录，未放宽 60 秒来宾预算。此处的测试不改变完整 L2、浏览器、实体机或正式阶段门状态。

## 本地 QEMU 验证结果

使用公开测试信任根、控制面关闭、项目双补丁 QEMU 10.2.2。最终三份镜像均通过构建、签名重建、输入核对、来宾执行和独立回放。每次启动都有一次创建和一次子进程退休，管道各读写一个字节，退出码、未结等待、OFD 引用、VM 存活页和保留均为零。

| 场景 | 子进程进入 EL0 次数 | 成功 exec 次数 | 内核 ELF SHA-256 |
| --- | --- | --- | --- |
| `runtime-linux-fork` | 6 | 0 | `c5a4dcffebc5ba77ca77d3e55f42df8a3bdd5cac4709c46cad0c8f0597d81c4e` |
| `runtime-vfork` | 8 | 0 | `5cb26d06e134c5f1de708815650b220adfa64a9a073a7c7a489f6b1bf1b5afa9` |
| `runtime-vfork-exec` | 9 | 1 | `2c8904f6682a0a7126b43497efa6d9fe8367872836a84bf46ae6e8c76fd8bfc2` |
