# v0.4.0 资源分配审核与整改记录

2026-12-26 · CyxReview · 工作分支 `work/v0.4.0-20261225`

## 第二轮整改结果

2026-12-26 · CyxOpt · 合入基线 `592dc5cd`。以下结果更新第一轮的 01 至 03 项。第一轮行号、现场数据与裁决仅用于追溯。

| 项目 | 变更与复验 | 仍需考虑的边界 |
| --- | --- | --- |
| 01 · P1 · 渲染进程 | Fusion 取消单渲染进程启动参数。`renderer_reuse.rs` 在 zygote 收取退出状态、线程停止、根退役、IPC 排空且代理关闭相关文件描述后，补充随机数据并换发新 PID。主机夹具占满 8 槽后连续复用同一非末尾槽 32 次，覆盖旧 PID、WNOWAIT、残留引用和随机源失败 | 同时最多 8 个渲染进程。未完成回收的槽仍被占用，身份空间和随机源仍须可用 |
| 02 · P1 · 私有物理页 | `private_pool.rs` 统一浏览器各角色的私有页，按根及代际记账，重用前清零。普通区 59,376 页，Fusion 加上已安装的 EFI 区后共 305,136 页，每页 4 KiB。主机夹具覆盖单根占用、12 根竞争、回收与旧租约失效 | 共用库存可能被某个根耗尽。每根的虚拟映射、页表和区域元数据仍受存储约束。显示、共享映射和可执行介质独立管理 |
| 03 · P2 · 调度存储 | `task_capacity.rs` 和 F02 调度器支持分段存储及多字位图。构建时加入 `--features cyxia-contracts/task-storage-wide` 可选 32 组、128 线程、128 待处理项。部署可用 `TaskCapacity::new` 选择更小的活动范围，测试覆盖跨段的 17 组、97 线程 | 默认仍预留 16 组、64 线程、64 待处理项。运行中不能追加存储段。CPU 授权、恢复槽及桌面和浏览器各自的线程表仍独立约束 |

两种布局各通过 1,465 项 Rust 测试，另通过 71 项相关主机用例。统一 CPU 池调度器在主机上从 102,880 增至 165,120 字节。四轮交替运行 `scheduler_bench`，每轮 15 × 20,000 次，单线程每轮中位数的中位数从 48.33 增至 54.00 ns。满表从 64 增至 128 线程时，密集调度从 478.91 增至 896.15 ns。两组满表负载不同，不能据此推断同负载的性能变化。

AArch64 签名任务默认及扩展构建、原生进程组试验构建、Fusion 发布构建均通过。Fusion 使用已有 ARM 目录做编译验证。已更新 Chromium 源码绑定、设计清单及 G1 数据摘要，静态检查通过。尚未在目标硬件验证 MMU 失效、浏览器冷启动、连续开关标签页或高负载公平性，仍需实机验收。

## 第一轮审核基线

本次检查 AArch64 签名任务、原生进程组、桌面用户态和 Fusion 浏览器的调度、内存、进程及线程分配。基准为本地 `fe0211478e108e7068b2540298e6c44a2a8abbdc` 加本次未提交变更。另在独立目录将涉及的代码和测试与上游 `592dc5cdc95d23dd447249b726a4572f31b778f2` 三方合并，未改动工作分支或已有文档、移植配置。

依据 [R7.12 总合同第 322 行](../design/v0.4/r7.12/00_Contract.md#L322)，容量须能追溯到硬件、实现存储或部署供给。审核按 F02 任务、F03 内存和 F12 记账追踪申请、授权、发布与回收。签名角色权限、CPU 时间承诺、恢复资源、未确认回执和身份隔离继续有效。F15 正式运行证据仍缺失。

## 第一轮发现的生产限制

下列结论来自静态调用链，置信度高。严重性针对将当前配置用于生产的情形。

| 编号与级别 | 证据和触发条件 | 影响与复验要求 |
| --- | --- | --- |
| 01 · P1 · 已证实 | 本地 `kernel/src/arch/aarch64/smp/browser_start/owner.rs:86` 以 `launched == 0` 约束 zygote。上游快照同文件第 13、105 行以及 `roles.rs:404,546` 为渲染进程保留 8 个身份，按累计启动位数选取下一个 | 同一 zygote 用尽身份后，即使旧进程已经退出，也无法再分配。应将并发槽与进程代际分开，确认 wait、根页表、端点与授权均已退役后再复用槽。回归须连续创建和退出超过 8 次，旧身份与旧端点均不得命中新进程 |
| 02 · P1 · 已证实 | 本地浏览器 `vm.rs:15–32` 固定每个根的 768 张页表、4096 个区域和各角色私有页。上游 Fusion 同文件第 32 行起仍为前四个角色分别划分 32768、6144、8192、6144 页 | 单个角色可能在其他角色空闲时耗尽私有页。应由内存所有者按部署资源发放独占页，撤映射、失效和清零完成后才能归还。需测单角色压力、并发竞争及回收后隔离 |
| 03 · P2 · 已证实 | `crates/contracts/src/task_capacity.rs:17` 和 `crates/prototype/src/domains/tasks/scheduler.rs:409,467` 的存储仍为 16 组、64 线程、64 待处理项。桌面 `crates/posix/src/usermem.rs:12`、`kernel/src/desktop/user/threads.rs:11` 在 COSMIC 下最多 40 × 16 个上下文，Fusion 的 `browser_start/threads.rs:5` 每根 63 个并发上下文 | 额外 RAM 不能自动扩大数组和位图。后续需同步改分段存储、位图、账本和调度查询，验证跨段放置、耗尽、撤销、恢复与公平性。原生试验的签名角色上限仍独立生效 |

## 已整改的既存问题

下列行为已通过代码路径及所列回归确认，置信度高。行号指本地整改后源码。

| 编号与级别 | 原触发条件及影响 | 修改和回归 |
| --- | --- | --- |
| 04 · P1 · 线程 | 浏览器工作线程退出后仅查找未使用槽，累计创建达到表长就返回 EAGAIN | `browser_start/threads.rs:112` 在无空槽时复用已退出的非首线程槽，分配新 TID，保留进程累计 CPU 时间并重置线程时钟。满表后连续复用 189 次，验证旧 TID、首线程保护、写回失败与再次耗尽 |
| 05 · P1 · 内存 | 稀疏映射反复解除后页表高水位不降，空表仍耗尽私有表池 | `browser_start/vm.rs:219` 在分配压力下仅回收完全清零的叶表和中间表，保留当前父表及 PROT_NONE 持有的帧。5 张表跨 79 个 GiB 区间反复映射，覆盖真实满表拒绝 |
| 06 · P2 · 调度 | 普通组已有 8 个线程时，即使共享注册表有余量也会被单组配额挡住 | `crates/kernel-core/src/control_plane/d02_profile.rs:164` 与 `signed_business/task_services.rs:557` 共享调度器容量。10 槽中允许同组第 9 个和其他组占用的 1 个并存，再申请保持排队。保留创建令牌、显式配置和旧构造器 |
| 07 · P2 · 映射 | 桌面匿名映射超过 2048 页时直接失败 | `kernel/src/desktop/memory/user_heap.rs:244`、`crates/ai-runtime/src/lib.rs:876` 按递减余额分批评估，全部通过后整笔申请一次授权。共享池模型在空闲 16384 页时允许 16352 页，拒绝 16353 页。私有模型也覆盖 2049 页和末批拒绝 |
| 08 · P2 · 进程 | 原生组按固定 32 次出生计数，且提前拒绝了保留身份前的最后一个合法值 | `native_owner.rs:117,146` 和 `signed_business/task_services/native_runtime/arena.rs:562` 使用已验证组的退役记录容量与身份空间，检查实际发放值。覆盖第 33 次、组号边界和溢出。仅对 `v0303-group-arena-trial` 生效，当前退役记录仍为 64 条 |
| 09 · P2 · 进程 | full-os 将等待回执当作内存页评估，最后两个已分配记录无法使用 | `kernel/src/desktop/user/spawn.rs:441` 先发布退出状态，再按回执表实际空位准入。测试覆盖最后一槽、满表、自动收取和 wait 仅一次。回执不再计为 AI 批准，进程本身仍需独立授权。演示配置保留原策略 |
| 10 · P2 · 线程 | PC 按百分比压缩已有上下文，COSMIC 另设 256 的总限额 | `kernel/src/runtime/os.rs:106` 先初始化页表池，`kernel/src/desktop/user/capacity.rs:19` 按真实可用进程槽乘每进程上下文数量计算。模拟 1、24、40 槽及无效输入，覆盖满额拒绝和释放恢复 |

## 验证记录

以下本地命令均以退出码 0 完成。Rust 测试共 1635 项，Python 主机用例共 26 项，后者内嵌的 Rust 夹具及预期失败的负对照未重复计数。页映射套件需独占构建环境，已在其他构建结束后串行重跑。

```sh
export RUST_MIN_STACK=16777216
cargo test --offline --locked -p cyxia-kernel-core --features v0303-group-arena-trial --lib --test v0303_lifecycle_capacity --test v0303_d02_profile_behavior --test v0303_d02_history_retirement --test v0303_d02_profile_validation
cargo test --offline --locked -p cyxia-ai-runtime --lib
cargo test --offline --locked -p cyxia-posix --lib --features cosmic-session
cargo test --offline --locked -p cyxia-prototype --features unified-cpu-pool --test spawn_reservation --test unified_cpu_owner_scheduler --test f02_scheduler_recovery --test f02_domain_scheduler_integration
python3 -B -m unittest tests.host.test_browser_thread_reuse tests.host.test_browser_table_pressure tests.host.test_child_collection tests.host.test_child_exit_custody tests.host.test_thread_prepare tests.host.test_page_map_batch tests.host.test_chromium_writer_wait
python3 -B -m unittest tests.host.test_native_arena_admission tests.host.test_native_arena_recovery tests.host.test_native_owner_runtime_lifecycle tests.host.test_native_receipt_retirement
```

本地 `cyxia-kernel` 的四组 `cargo build --offline --locked --release` 均成功链接。AArch64 使用 `aarch64-unknown-none-softfloat`，分别选择签名任务目录及 `prototype-memory`、测试目录及 `v0303-group-arena-trial`、关闭默认特性及控制面后的 `fusion-chromium-internet`。Fusion 借用已有 ARM 目录，未匹配正式固定摘要，仅支持编译验证。x86_64 使用 `x86_64-unknown-none`、关闭默认特性及 `os-runtime`，直接链接高半区失败后按 `tools/os_x86.py:20` 的编码选项成功。未构建完整 x86 COSMIC 镜像。

独立上游合并目录的 Fusion、原生进程组、x86 运行时发布配置通过 `cargo check`，AI 运行时 62 项及浏览器线程、页表、子进程回执共 4 项主机测试通过。该结果不含上游全套回归。

## 第一轮待验证风险与裁决

已检查分配与失败路径、单 CPU 所有权、身份和授权边界、回收记账、架构约束及回归。页表夹具使用模拟屏障，未验证真实 MMU、跨核失效或峰值延迟。需要在目标机测量满表扫描开销、跨组饱和时的公平性，并验证新回执计数的消费者。未运行 QEMU、实体机、浏览器完整冷启动和长期负载，也未完成正式实时、JIT 或浏览器资格验证。

**建议暂缓生产放行。** 优先关闭 01、02，按目标部署验证 03。若回归需回退，应按子系统成组恢复分配与记账实现，在重启后重新建立资源表，保留本次边界用例用于复验。
