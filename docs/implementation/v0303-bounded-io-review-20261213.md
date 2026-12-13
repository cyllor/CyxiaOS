# V0.30.3 动态输出、块设备和构建证据审查

2026-12-13，基于集成分支 `work/v0303-unified-integration` 的 `3ec0b468`。按十组并行检查近期变动的代码路径，复测时限制并发，减少编译对计时测试的干扰。十组主机用例共 415 项，414 项通过。Linux 进程组探测依赖 `fork` 和 `/proc`，在本机跳过 1 项。

## 审查范围和决定

| 组 | 入口 | 主机用例 | 发现与处理 |
|---|---|---:|---|
| 01 | 实时调度和发布 | 12 | `Contract::analyze` 只做必要条件筛查。保持准入语义，修复发布夹具对 `PlanView`、时间戳和保持时间的使用。14 个变异都须触发指定断言，编译失败不计通过。 |
| 02 | AArch64 动态输出 | 14 | `dynamic_writev` 在后续向量失败时丢失已发布的字节数。现在返回已写前缀，调用方只重试剩余部分。 |
| 03 | 原生进程生命周期 | 11 | `native_owner.rs` 的初次回复和恢复路径都可能复制结果。合并前要分清用户态复制完成与子进程释放完成。 |
| 04 | VM 与页表 | 16 | `retire_inner` 和 `prune_empty_inner` 会重复校验页表。保留跨 Busy 重入的校验。仅在 macOS 主机夹具中适配 Mach-O 段名。 |
| 05 | FILE 服务 | 43 | `execution_bridge.rs` 的首次提交和 ACK 后续提交流程相似。涉及取消与确认顺序，保留各自的状态转换。 |
| 06 | VirtIO 块设备 | 16 | 设备失败后再次轮询仍会申请续期，拒绝续期会妨碍已核验完成项的 ACK。现在先判设备状态，轮询和排空复用容量检查。 |
| 07 | Linux 进程和 POSIX | 78 | `retain_many` 在稀疏句柄下也扫描完整表。保留别名计数与写前预检，先评估不同密度。主机测试统一临时目录的物理路径。 |
| 08 | Chromium 检查点 | 63 | 保存时对成功写出的压缩字节计算摘要，关闭 gzip 后再取结果。恢复时仍独立检查归档和文件树。 |
| 09 | 控制面运行证据 | 51 | `Evidence.hashed` 按块计算一次 SHA-256，实际摘要同时用于登记和比对。每次检查重新打开文件。 |
| 10 | 集成验证 | 111 | 保留动态 SDK 构建与重验时的独立 ELF 读取。调度和动态输出回归进入集成分支的常规检查，检查点回归进入 Chromium 工作流。 |

## 行为与测量

* 写入前复制失败仍返回原错误，零进度的可重试错误仍保留续执行。输出只发布本次覆盖的 8 字节数据字，最后发布长度。主机测试遍历 256 字节缓冲区的 32,896 组合法非空追加位置和长度，检查前缀、新数据和尾部零填充。额外在夹具的 `observe` 入口统计数据区写入，256 次单字节写入从 8,192 次降至 256 次。计数不含长度和诊断字段。
* 块设备保留 8 次容量快照上限、250 ms 超时与原有检查点顺序。失败重试不再触发新回调。已验证完成项仍须显式 ACK。按仓库工具重算 `cyxia-driver-virtio` 的源输入摘要，保留 CDCF 配置和兼容性约束。
* 检查点保存省去一次完整压缩文件回读。拒绝短写和越界，失败时清理临时产物。使用合成文件验证 gzip 尾部、摘要、时间戳和链接还原。未在此轮构建或运行完整 Chromium。
* 对 32 MiB 加 3 字节的合成日志，构造文件后用 `tracemalloc` 测量三次汇总的峰值中位数，Python 分配从 33,574,118 降至 673,374 字节。读取块为 256 KiB，文件上限仍为 512 MiB。此测量只反映 Python 分配，不代表进程 RSS 或端到端耗时。

## 验证记录

环境为 macOS arm64、Rust 1.95.0 和 Python 3.15。以下套件存在重叠，分别计数。

* Rust 工作区排除裸机内核后 3,216 项通过，1 项按仓库设置忽略。该项是需要指定输出目录的冷启动输入导出器。动态运行时内核核心套件 992 项通过，VirtIO 全特性 189 项通过。
* 集成分支和 Chromium 基础工作流的相关 Python 命令分别运行 252 项和 174 项，前者跳过 1 项 Linux 进程组检查，后者全部通过。CDCF 与控制面等补充套件 229 项中同一项跳过。测试登记表的 199 项一致性检查通过，正式验收状态保持原值。
* 格式检查、VirtIO 全目标严格 Clippy、CDCF 预链接、x86_64 裸机检查和使用公开测试签名目录的 AArch64 动态试验构建通过。
* 使用固定版本 QEMU 10.2.2 和公开测试签名运行 AArch64 动态 SDK。初稿与 `fdfb5720` 的首次标准试验均在 120 秒截止时报告 `FAIL`。后者在同一签名内核下复测通过，客体末次结算为 101.385 秒。基线为 109.006 秒，独立延长诊断为 121.407 秒。完整结果见 [PR #339](https://github.com/cyllor/CyxiaOS/pull/339)。启动批次数有波动，这些样本不足以推断端到端性能变化。

## Chromium 源码下载复核

两个工作流在取得源码时遇到 HTTP 429。SDK 适配器和基础源码下载现在共用 `SourceFetcher`，工作流显式选择已有的 Chromium Gitiles 源。保留固定提交、文件大小、SHA-256、Git blob 与补丁结果校验。单次执行只使用所选源，GitHub 镜像仍可手动选择。

同一来源串行下载。每个文件最多 4 次请求，仅在打开请求收到 429、502、503 或 504 时退避。遵守 `Retry-After`。缺少该字段时，限流依次等待 15、30 和 60 秒，临时服务错误依次等待 1、2 和 4 秒。整批最多累计等待 180 秒，按单调时钟检查 600 秒期限。超出预算即失败并清理临时目录。已开始的阻塞读取可能迟于截止时间返回，发布前会再次检查。

本地 Gitiles 实测在 429 后等待 15 秒恢复。适配器的 88 个固定文件和基础流程的 76 个固定文件均通过校验并完成补丁组合。87 项源码、下载和适配器测试通过，包括只重试当前文件、累计等待、超时清理、重试后内容变化与永久错误。完整 SDK 主机套件 151 项中 149 项通过，本机未装 GnuPG，跳过 2 项。

## 复现主机检查

从仓库根目录执行。每行 `host_tests` 对应表中一组。动态运行时试验另需固定版 QEMU、SDK 输入和公开测试签名目录，见 [动态 SDK 工作流](../../.github/workflows/native-dynamic-sdk.yml)。

```bash
set -e
export PYTHONPATH=tools:tests/host:.
export RUSTC="$(rustup which rustc)"
cargo fetch --locked
cargo fmt --all -- --check
cargo test --locked --offline --workspace --exclude cyxia-kernel --no-fail-fast
cargo test --locked --offline -p cyxia-kernel-core --features v0303-dynamic-runtime-trial --lib
cargo test --locked --offline -p cyxia-driver-virtio --all-features
cargo clippy --locked --offline -p cyxia-driver-virtio --all-targets --all-features -- -D warnings
cargo check --locked --offline -p cyxia-kernel --target x86_64-unknown-none --no-default-features
host_tests() {
    python3 -B -m unittest -v "${@/#/tests.host.test_}"
}
host_tests v0303_realtime active_scheduler_publication signed_scheduler_settlement scheduler_publication_contract  # 01 · 12
host_tests native_dynamic_output native_dynamic_read_submit native_dynamic_wake native_dynamic_stack_copy native_dynamic_exit_boundary native_runtime_registry  # 02 · 14
host_tests native_owner_runtime_lifecycle native_owner_pipe_continuation native_owner_wait_custody native_owner_fork_staging native_owner_recycle  # 03 · 11
host_tests native_vm_pool native_vm_fault_cost parallel_vm_stop process_vm_owner signed_resident_fence sparse_vm_cost  # 04 · 16
host_tests file_execution_cache file_execution_lease file_execution_open file_retry_custody file_worker_observation file_worker_observation_writer file_zero_scan  # 05 · 43
host_tests scratch_block_metered scratch_block_observation scratch_zero_batch  # 06 · 16
host_tests linux_process_fixture linux_process_owner linux_process_native_ci lac_gap3_linux_vm  # 07 · 78
host_tests chromium_content_shell_ci chromium_content_shell_build chromium_binding_freshness chromium_va_layout chromium_compile_receipt  # 08 · 63
host_tests verify_ai_control control_remediation verify_smp  # 09 · 51
host_tests preparation_skip_evidence verify_lac_gap3_evidence native_dynamic_sdk_ci native_owner_native_ci  # 10 · 111
python3 -B -m unittest -v tools.test_summarize_control_plane_runtime tools.test_cdcf_dpt
python3 -B -m unittest -v tests.host.test_chromium_port tests.host.test_chromium_runtime tests.host.test_range_download
python3 -B -m tools.verify_v0302_test_registry_candidate --check
```
