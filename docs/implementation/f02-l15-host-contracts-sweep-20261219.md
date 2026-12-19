# F02 L15：集成后 Native owner host-contracts 全量清扫（2026-12-19）

## 结论

- 工作树：`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-host-sweep-20261219`
  分支 `work/v0303-f02-host-sweep-20261219`，起点 `e44c89f2`（含 0ae29256
  D02 layout staging、49112cf7 rt-inputs、e44c89f2 FILE fetch fix）。
- 按 `.github/workflows/native-owner-executors.yml` 的 `host-contracts` 步骤
  （第 192–333 行）逐条复现：8 个 cargo 测试步骤、85 模块 unittest 清单、
  R402 signal restart 与 `v0301_ipc_notify`、`cargo fmt --all --check`
  全部通过（详见下表）。
- 未发现产品真实回归，未修改任何产品源码，也没有放宽断言。只修了 1 个
  macOS host 兼容问题：`tests/host/native_runtime_file_support.py` 的
  POSIX rlib 身份判定在 macOS 的 cargo uplift 上是复制而非硬链接，导致
  `test_native_dynamic_file_owner` 两个测试在 `library()` 阶段报
  `unique current POSIX artifact identity missing`。
- L11 的 `tests/host/test_native_arena_recovery.py` /
  `native_arena_recovery_harness.rs.in` 未改动；在 `e44c89f2` 上其 4 个
  parent 测试全部通过。日志里的 `test result: FAILED` 是 negative-control
  子进程的预期输出，不是 parent unittest 失败（见下）。
- 残余（不在 host-contracts 步骤内）：`e44c89f2` 改了
  `file_owner/client_read.rs` 与 `execution_bridge.rs`，但没有刷新
  `ports/chromium/sandbox_profiles.json` 的 reference digest，
  `tests.host.test_chromium_binding_freshness` 因此 7 errors + 2 failures
  （Chromium binding-freshness job 会红）。这是 commit 说明中已声明的
  integration owner 待办，本 lane 未代改。

## 环境

- Darwin arm64 26.5.2，Python 3.15.2，rustc 1.95.0（rustup toolchain），
  cargo 1.95.0。
- `git cyx-run` + 外置 `CARGO_TARGET_DIR=/Volumes/MacData/CyxiaOS/v0.30.3/tmp/l15-host-target`
  （从同基线附近的 d02-config target 克隆，cargo 正常增量重建）。
- 注意：本机没有 Linux_x64 的 pinned clang/`ld.lld`（`native-fixture-tools`
  action 取的是 `Linux_x64/clang-llvmorg-24-init-14453-ge063be79-1.tar.xz`）。
  该环境差异影响 3 个 `setUpClass`，处理见下。

## host-contracts 复现结果

| 步骤（workflow 对应行） | 命令（工作树内，RUSTUP_TOOLCHAIN=1.95.0） | 退出码 | 结果摘要 |
| --- | --- | ---: | --- |
| kernel-core（216–222） | `cargo test --locked --offline -p cyxia-kernel-core --features v0302-candidate,v0303-native-owner-trial` | 0 | 56 个 test binary，1412 passed、0 failed、1 ignored |
| posix native-owner（223–228） | `cargo test --locked --offline -p cyxia-posix --features native-owner-trial` | 0 | 32 个 binary，568 passed、0 failed |
| posix metadata（229–230） | `cargo test --locked --offline -p cyxia-posix --features native-owner-trial,native-owner-metadata-v1` | 0 | 32 个 binary，570 passed、0 failed |
| native epoll（231–233） | `cargo test --locked --offline -p cyxia-posix --features native-ipc-trial,native-owner-metadata-v1 --test native_epoll_abi` | 0 | 10 passed |
| prototype admission（234–236） | `cargo test --locked --offline -p cyxia-prototype --test native_owner_admission_budget --test application_resource_observation` | 0 | 7 passed |
| posix files v1（237–243） | `cargo test --locked --offline -p cyxia-posix --features native-ipc-trial,native-owner-metadata-v1,native-runtime-files-v1 --test native_runtime_file --test native_epoll_abi --test native_ipc_abi --test native_stream --test native_process` | 0 | 5 个 binary，40 passed |
| posix files v2（237–243） | 同上，`native-runtime-files-v2` | 0 | 5 个 binary，40 passed |
| R402 ipc_notify（312–314） | `cargo +1.95.0 test --locked --offline -p cyxia-kernel-core --features v0301-candidate --test v0301_ipc_notify` | 0 | 15 passed、0 failed（workflow grep 断言满足） |
| 85 模块 unittest（244–299） | `RUSTC=... PYTHONPATH=tools:tests/host:. python3 -B -m unittest -v <85 modules>` | 0 | 444 tests，OK（skipped=1），336.860s |
| R402 signal restart（300–320） | `CYXIA_SIGNAL_RESTART_EVIDENCE=... python3 -B -m unittest -v tests.host.test_native_signal_restart` | 0 | Ran 2 tests，OK（workflow grep 断言满足） |
| 格式（321–327） | `cargo fmt --all -- --check` | 0 | 无 diff（等价于 workflow 的 `cargo fmt --all` + `git diff` 为空） |

Kernel-core 的 1 个 ignored 是 workflow 既有的忽略项，与本次变更无关。
unittest 的 1 个 skipped 是 `test_metadata_gate` 的
`signed_elf_aggregate_passes_frozen_startup_gate`（需要完整签名 AArch64 ELF，
CI 同样 skipped）。

## 兼容性修复：macOS cargo uplift 的 POSIX rlib 身份

修复前（未改任何文件、PATH 无 `ld.lld`）在 85 模块清单上得到：

```
Ran 428 tests in 711.221s
FAILED (failures=2, errors=3, skipped=1)
```

其中 2 个 failure 都是
`tests.host.test_native_dynamic_file_owner.NativeDynamicFileOwnerTests`
（`test_actual_read_context_offset_close_and_failure_continuations`、
`test_parallel_worker_file_read_is_rejected_before_acceptance`），失败点
不是产品断言，而是 `tests/host/native_runtime_file_support.py:32`：

```
AssertionError: unique current POSIX artifact identity missing
```

原因：`library()` 调 `cargo build --lib -p cyxia-posix --features
native-ipc-trial,native-runtime-files-v1 --config profile.dev.panic="unwind"
--message-format=json`，从 JSON 行取到的 `artifact` 是
`target/debug/libcyxia_posix.rlib`，再用 `samefile` 在 `debug/deps` 里找
同一个 inode 的 hashed rlib。Linux cargo 把 uplift 的顶层 rlib 与
`deps/libcyxia_posix-<hash>.rlib` 硬链接；但本机 cargo 1.95.0 在 macOS 上
是**复制**（最小 lib probe 也复现：顶层与 deps inode 不同），于是 `bound`
为空。

修复（`tests/host/native_runtime_file_support.py`）：`samefile` 找不到时，
从同一次 compilation 的 JSON 行里的 `deps/libcyxia_posix-<hash>.rmeta`
取同一 `<hash>` 的 `deps/libcyxia_posix-<hash>.rlib`（并校验文件存在且
恰好 1 个）。这仍然是“本次编译返回的精确 hashed artifact”，不信任可能
被其它 feature build 覆盖的顶层别名；Linux 的 `samefile` 路径保持不变。

修复后验证：

| 命令 | 结果 |
| --- | --- |
| `python3 -B -m unittest -v tests.host.test_native_dynamic_file_owner` | Ran 2 tests，OK（两个 harness 各 9 个 Rust 测试通过） |
| `python3 -B -m unittest -v tests.host.test_native_dynamic_exit_boundary tests.host.test_native_dynamic_output tests.host.test_native_parallel_retirement_publication`（同 helper 的其它调用方） | Ran 8 tests，OK |
| 85 模块全量（含上面的 `ld.lld` 环境 shim，见下） | Ran 444 tests in 336.860s，OK（skipped=1） |

## 本机环境差异：缺少 `ld.lld`

修复前全量运行的 3 个 `setUpClass` ERROR（不影响产品/断言）：

- `tests.host.test_native_owner_epoll_fixture.CompiledEpollMaskTests`
- `tests.host.test_native_owner_epoll_fixture.EpollWaitSignalFixtureTests`
- `tests.host.test_native_thread_signal_fixture.NativeThreadSignalFixtureTests`

三处都在 `compile_fixture` / `setUpClass` 抛
`compiled ... fixture ... requires clang and ld.lld`：`shutil.which("ld.lld")`
在本机为 None。CI 的 `native-fixture-tools` action 会安装仓库锁定的
Linux_x64 Clang+LLD（`CYXIA_CC` 指向该 clang），本机 Darwin arm64 无法运行
该 Linux 二进制。1.95.0 Rust 工具链自带 `rust-lld`（LLD 22.1.2），把它
软链为临时目录的 `ld.lld` 并设置 `CYXIA_CC=/usr/bin/clang`（Apple clang 17）
后重跑：

| 命令（临时 PATH shim，未入库） | 结果 |
| --- | --- |
| `python3 -B -m unittest -v tests.host.test_native_owner_epoll_fixture` | Ran 15 tests，OK |
| `python3 -B -m unittest -v tests.host.test_native_thread_signal_fixture` | Ran 4 tests，OK |

所以这 3 个 ERROR 是本机缺 pinned fixture tool 的环境问题，不是测试或产品
回归；最终全量重跑带上该 shim，测试总数从 428 恢复到与 CI 一致的 444。
（最初 428 = 444 − 19 个 fixture 类测试 + 3 个 setUpClass ERROR。）

## L11 recovery harness 与 CI 基线核对

- 本地 `e44c89f2` 上 `test_native_arena_recovery` 的 4 个 parent 测试
  （`test_actual_failed_dispatch_routes_to_paid_recovery`、
  `test_actual_paid_recovery_and_parent_child_custody`、
  `test_closing_and_zombie_success_codes_cannot_hide_executor_failure`、
  `test_negative_controls_reject_missing_proofs_and_early_completion`）全部
  通过。日志中大量 `test result: FAILED` / `arena_recovery_pending()` 来自
  negative-control 子进程（例如 `gate_drain_alone_cannot_forget_an_active_scheduler_grant`
  等），parent 断言按预期检测到失败后继续并最终 `ok`。
- 对照 CI run `50432094071`（head `fcbf724f`，branch
  `work/v0303-f02-gapfix-20261219`，job `155607931793`）完整日志：
  `Ran 444 tests in 178.109s / FAILED (errors=1, skipped=1)`，唯一 error 是
  `test_process_vm_owner.test_actual_frozen_startup_storage_contracts`
  （`expected one const declaration for GROUPS, got 0`，L02 D02Profile 后
  布局 staging 失效）。`0ae29256` 已在本工作树修好该 staging；本地该模块
  5 个测试全部通过（`test_actual_frozen_startup_storage_contracts ... ok`）。
- 因此在该集成树上未发现 host-contracts 非 recovery 的残留失败；
  `e44c89f2` 之后新增的改动（L04 client_read/execution_bridge、
  L12 rt-inputs、0ae29256）没有破坏 host-contracts 清单。

## 残余 / 未运行

- **Chromium binding freshness（host-contracts 之外，需 integration owner）**：
  `tests.host.test_chromium_binding_freshness` 结果
  `Ran 9 tests / FAILED (failures=2, errors=7)`，根因是
  `ports/chromium/sandbox_profiles.json` 的
  `reference_backend.source_evidence[96]`（`client_read.rs`，绑定
  `7ce569a9d537...`，实际 `7106076b94d5...`）与 `[97]`
  （`execution_bridge.rs`，绑定 `fcac7aeb6a26...`，实际 `7e5987dd377e...`）
  在 `e44c89f2` 之后过期。`e44c89f2` 的 commit message 已声明需要
  integration owner 刷新 pinned source digests；本 lane 不改 Chromium
  profile/candidate 绑定（不属于 host-contracts 写范围）。
- 本机没有 Ubuntu 24.04 环境，未在 CI 同款 pinned Clang/LLD 上重跑；本地
  用 rust-lld/Apple clang 的 shim 只能证明 fixture 测试本身通过（见上）。
  未运行 native/QEMU 用例（host-contracts 本来不跑）。
- 未修改 `tests/host/test_native_arena_recovery.py` 与
  `tests/host/native_arena_recovery_harness.rs.in`（L11 所有权）；本分支
  未包含 L11 的后续编辑。
- 未修改产品代码。

## 复现要点（本机）

```sh
cd /Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-host-sweep-20261219
export RUSTUP_TOOLCHAIN=1.95.0 RUSTC="$(rustup which rustc)" PYTHONPATH=tools:tests/host:.
# 85 模块完整清单在：
#   /Volumes/MacData/CyxiaOS/v0.30.3/tmp/l15-host-logs/modules.txt
# 无 ld.lld 的机器可临时：
#   PATH=/Volumes/MacData/CyxiaOS/v0.30.3/tmp/l15-host-logs/bin:$PATH CYXIA_CC=/usr/bin/clang
# 其中 bin/ld.lld -> 1.95.0 toolchain 的 rust-lld
git cyx-run cargo test --locked --offline -p cyxia-kernel-core --features v0302-candidate,v0303-native-owner-trial
# ...其余 cargo 步骤见上表...
git cyx-run python3 -B -m unittest -v $(cat /Volumes/MacData/CyxiaOS/v0.30.3/tmp/l15-host-logs/modules.txt)
```
