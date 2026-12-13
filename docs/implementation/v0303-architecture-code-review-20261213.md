# V0.30.3 架构与代码审核 · 2026-12-13

基线为 `work/v0303-unified-integration` 的 `3ec0b468`。本次从十个方向并行检查，重点追踪跨模块传递的时间、文件身份和通知。各组测试有重叠，按实际配置分别报告。

## 关键发现

- **预算结算**　`BudgetLedger::settle` 原来只要收到尾段样本就判定超时。若任务恰好在窗口边界停止，补一份零时长样本也会关闭后续准入。现在结算与时钟高水位共用最后一份有效样本的结束时间，并与本次授权截止时刻比较。回归测试覆盖准时、晚 1 ns、提前到期的短授权和零时长内计数器增长。
- **文件系统与 POSIX**　RAMFS 已按槽位找到目录项，`getdents` 又按路径查找元数据和 inode。现在 RAMFS 直接借出该槽位的名称、类型和身份结果，POSIX 仍负责同名启动资源的优先级、目录偏移及短缓冲区处理。快照写入将版本、所有权、序列号和长度检查合并到一次预检，确认可写后再编码。回归覆盖已删除但仍被引用的文件、同名重建、符号链接、v1 至 v3 格式和失败时输出不变。
- **通知生命周期**　桌面系统调用和轮询路径会执行 `observe_filesystem`。原实现每次都扫描打开文件描述（OFD）表来反查 inotify 实例的所属对象。现在实例保存包含槽位和代际编号的句柄，最后一个引用释放时清除，表借用结束后再唤醒 epoll。测试在重新采样前检查等待者状态，覆盖 `dup`、关闭、槽位重用及不同事件掩码。桌面 epoll 主机测试补入生产代码引用的 `inet` 模块，并检查未启用网络后端时的 `ENOSYS`。
- **设计与实现的一致性**　历史设计包在带符号链接的临时目录下曾误报路径不匹配。两处重放入口统一解析临时根路径，在准备工作流增加回归用例。D07 保留源码的静态检查改为验证 `PlanView` 下准备前后的两次校验及发布顺序。Chromium 更新三个源码摘要、变更原因及 16 处证据引用，保留历史记录及原有容量限制。

## 主机性能对照

在同一台 arm64 macOS 主机使用 Rust 1.95.0、默认特性和 release 配置。每项预热一次，每轮取 7 组耗时中位数，5 轮交替两个版本的先后顺序，再取中位数。时间单位为每次操作的纳秒。

| 操作 | 每组次数 | 基线 | 本次 |
| --- | ---: | ---: | ---: |
| 从偏移 2 开始枚举 48 个子目录，含重置偏移 | 10,000 | 8,620 | 1,541 |
| 无 inotify 实例时观察文件系统 | 1,000,000 | 80 | 19 |
| 编码 4 个 128 字节文件，生成 992 字节 v1 快照 | 100,000 | 224 | 109 |

默认主机配置的 `OpenDescriptions` 从 113,664 增至 113,792 字节。独立的 `native-owner-metadata-v1` 配置仍通过 64 KiB 存储上限测试。以上数据只适用于所列输入，不能据此推算满载、磁盘 I/O 或原生系统的延迟。

复现时将本分支的 [ramfs_scan.rs](../../crates/posix/examples/ramfs_scan.rs) 复制到基线的相同路径，在两个独立工作树各运行下列命令。示例检查输出长度，耗时不作为 CI 通过条件。

~~~sh
cargo run --locked --offline --release -p cyxia-posix --example ramfs_scan
~~~

## 十项检查

| 范围 | 本地结果与边界 |
| --- | --- |
| 01 设计追溯 | 207 个标识，6 个辅助模型，23,376 个可达状态，335,019 条边，检测到全部 16 个刻意变异。临时目录别名回归通过。 |
| 02 调度与发布 | 发布契约、签名调度结算、单核分时及时间片获批后重置等待时间的测试通过。`test_active_scheduler_publication` 的测试代码缺少当前接口，见下文。 |
| 03 虚拟内存 | 稀疏映射成本及原生池记账测试通过。页表批处理的 2 项测试在空闲主机上复测通过。`test_process_vm_owner` 在 macOS 上使用了 ELF 节名，见下文。 |
| 04 文件与快照 | 36 项主机测试通过，含并发超时后单独复测的 3 项。RAMFS 默认及 `full-os` 配置分别通过 35、40 项。 |
| 05 设备与网络 | 设备表、环形队列、IRQ 与网络分段跟踪共 34 项通过。 |
| 06 预算与计时 | 7 项主机检查通过。`v0303-realtime-trial` 内核核心库 1,018 项及 5 个相关集成测试目标的 45 项通过。 |
| 07 控制平面 | 附加、结算、运行报告与注册表检查共 39 项通过。候选注册表的 199 个用例通过一致性校验。 |
| 08 Linux 进程 | 使用规范化的临时路径重跑，进程夹具、构建身份、所有者与运行期生命周期共 78 项通过。 |
| 09 Chromium | 绑定、装载、打包、地址空间、页表等 123 项通过。上游与小地址空间配置分别保留 10 和 9 个原生运行阻塞项，均为 `BLOCKED_NATIVE_RUNTIME`。 |
| 10 工作区与架构 | 内核布局检查覆盖 330 个 Rust 文件。工作区及 AArch64、x86_64 候选内核依赖检查通过。POSIX 默认、原生元数据和 COSMIC applet 配置分别通过 348、350、350 项。默认工作区按 CI 特性运行，3,415 项通过，0 项失败，1 个冷启动输入导出器按仓库标记跳过。 |

调度和虚拟内存两组测试在基线上已失败。在临时副本保留本分支生产代码，换用 [PR #339](https://github.com/cyllor/CyxiaOS/pull/339) 提交 `d2906e3e` 的 `test_active_scheduler_publication.py`、`active_scope_harness.rs`、`active_selection_harness.rs` 和 `test_process_vm_owner.py` 后，8 项均通过。本分支未合入这 4 项修改，交叉验证结果单独记录。

AArch64 与 x86_64 候选内核均已链接。x86_64 使用仓库脚本生成内核和启动镜像，状态为 `BUILT_NOT_RUN`。另有 61 项构建参数、依赖和设计追溯测试通过。

## Chromium 下载限流复核

首次推送和 PR 的源码准备、SDK 适配器构建均在下载阶段收到 HTTP 429。单独移植 [PR #339](https://github.com/cyllor/CyxiaOS/pull/339) 截至 `65a1b365` 的两个 Chromium 工作流、共享下载器及其测试，共 7 个文件。工作流明确选用 Gitiles，逐个下载固定版本的文件，收到限流后暂停同源请求。每个文件最多尝试 4 次，整个任务共享 180 秒等待预算和 600 秒总时限。下载后仍校验长度、SHA-256 与 Git 对象标识。

在该版本的下载器上，76 个固定源码文件经历 4 次限流，每次等待 15 秒。用本分支完成源码校验、补丁应用和两项 C++ 主机测试。复用这 76 个文件，另取 12 个适配器输入后，88 个源文件通过联合校验及补丁处理。下载、绑定及布局相关的 122 项测试通过。更大范围的工作流测试在本机有 2 项需要 Linux `/proc`，2 项因缺少 GnuPG 跳过。以上记录不代表浏览器原生运行验收。

## 复核命令

使用仓库锁定的工具链和已缓存的依赖。x86_64 高地址内核需要构建脚本提供的大代码模型，运行前确保主机空闲且输出目录尚未创建。

~~~sh
export RUST_MIN_STACK=16777216
cargo fmt --all -- --check
cargo test --locked --offline --features cyxia-kernel-core/v0301-candidate,cyxia-kernel-core/v0302-candidate,cyxia-net-transport/tls
cargo test --locked --offline -p cyxia-ai-fs --features full-os
cargo test --locked --offline -p cyxia-posix --features native-owner-metadata-v1 --lib
cargo test --locked --offline -p cyxia-posix --features cosmic-applets-v1 --lib
cargo test --locked --offline -p cyxia-kernel-core --features v0303-realtime-trial --test v0302_resources --test v0302_timer_bounds --test read_clock_v3 --test realtime --test v0302_cpu
cargo build --locked --offline -p cyxia-kernel --target aarch64-unknown-none-softfloat --features v0302-candidate
python3 -B tools/os_x86.py build --feature v0302-candidate --output artifacts/v0303-review-x86
python3 -B -m unittest tests.host.test_epoll_sampling
python3 -B tools/check_kernel_layout.py
python3 -B tools/verify_v0303_sync.py --self-test
python3 -B -m unittest tests.host.test_v0303_design_snapshots tests.host.test_timer_preparation_projection
python3 -B tools/chromium_profile_bindings.py
python3 -B -m unittest tests.host.test_chromium_port tests.host.test_chromium_runtime tests.host.test_range_download tests.host.test_chromium_binding_freshness tests.host.test_chromium_va_layout tests.host.test_chromium_compile_receipt
~~~

本次未在本地执行 QEMU 或真机验收。设计准备包仍有 72 个开放冻结检查项和 14 个未绑定部署参数，G0 为 `REVIEW_PENDING`，G1 为 `NOT_READY`，后续正式门禁保持 `NOT_RUN`。
