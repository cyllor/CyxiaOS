# V0.4.0 / R7.10 F04.WaitEnroll — wait bridge trial 进入 default（2026-12-26）

> **第16轮 owner 裁决后补（2026-12-26）：** `v040-owner-decisions-20261226.md` D1 Q1
> 接受**当前 default-enabled 状态、不 revert**（`v040-ipc-wait-bridge-trial` 留在 default，
> 仅 `cyxia_startup_catalog` signed 构建实际编译）；下文“owner 可 revert”为当时快照。
> verification 仍 `NOT_RUN`，无运行证据。汇总见
> `v040-f04-owner-signoff-round16-20261226.md`。

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`。
设计仍 **Proposed / NOT_RUN**；本切片不改 `docs/design`、不新增 syscall 号/wire 字段/ABI，
不提升任何门。它是 `v040-f04-waitenroll-binding-20261225.md` 窄 BOUND 的配套：把
`F04.WaitEnroll` 唯一实现入口所依赖的 trial feature 从默认关闭改为默认启用。

## 结论与默认语义

- `kernel/Cargo.toml:19` 的 `default` 追加 `v040-ipc-wait-bridge-trial`。`:335` 的空 feature
  不变，`signed_syscalls.rs` 源文件与 sha256 未变（`cf042de0…c685f`）。
- 该 feature 只在 `cyxia_startup_catalog` signed 构建实际编译：`smp.rs:94-96` 在该 cfg 下
  选 `production/authorized.rs`（`:43` `mod signed_syscalls;`）；未设 `CYXIA_STARTUP_CATALOG_DIR`
  的默认 aarch64 构建仍选 `production/resident.rs`，不编译 `signed_syscalls.rs`。因此
  “feature 在 default”只影响 catalog signed；非 catalog default 的行为路径完全未变。
- 无 feature 冲突：feature 为 `[]`，无其它 feature 依赖；`kernel/src` 中该 cfg 的 9 处
  全部在 `signed_syscalls.rs`。`v040-time-quality-candidate`、
  `v040-f03-shared-ro-map-trial` 等其余 trial 仍 default-off。
- 语义边界不变：只接 blocking recv 的 `Ok(None)`（空队列且未到 deadline）→
  `enroll_blocking_recv` → `WaitModel::enroll`；copyout + `finish_copy` 成功才
  `complete_recv`，native `Timeout` 走 `timeout_blocking_recv`，native ACK 成功走
  `acknowledge_and_retire`。仍走既有 `BLOCKED`→PC 回退重试；无 F02 park / F09 timer /
  新 ABI / 新 syscall。
- 内存：每 route 一个 `RecvWaitBridge<1, 1>`（208 B），`MAX_ROUTES=8` 最多 +1664 B，仍在
  既有 `size_of::<Services>()` → `Row::IpcAndCompletion` charge 内（512 KiB 上限），
  无新池/静态。
- 默认启用是工程决策，owner 可 revert：从 `default` 删该项即回到 2026-12-25 的默认关闭
  状态。design 文件与 verification status 未改；BOUND 仍为窄 scope、`NOT_RUN`。

## 改动

| 文件 | 内容 |
|---|---|
| `kernel/Cargo.toml:19,332-335` | default 追加该 feature；注释改 Default-enabled（仅 catalog signed 生效、owner 可 revert） |
| `tests/host/test_a09_impl_08_wake_route.py`; `test_a09_r2_w08_wake_route_wiring.py`; `test_a09_r2_w09_completion_unified.py` | 旧精确 default 字符串追加新 feature |
| `tests/host/test_v0303_realtime_default.py` | fixture 的 kernel features 追加新 feature |
| `tools/verify_v0303_realtime_default.py` | `REQUIRED_FEATURES` 追加新 feature |
| `tools/linux_process_native_ci.py` | `DEFAULT_BOARD_FEATURES` 追加新 feature |
| `tools/test_v19_native_security_source.py` | 默认列表断言追加，并断言该 feature 在闭包内 |
| `tests/host/test_r710_implementation_binding.py` | binding gate：从“不在 default”改为“在 default，但仍仅 catalog signed 构建编译” |
| `crates/kernel-core/src/security/ipc_wait_bridge_v040.rs`; `security/mod.rs`; `tests/v040_ipc_wait_wiring.rs` | 只改 “default-off” 注释为 default-enabled；无代码行变更 |
| `docs/implementation/v040-f04-waitenroll-binding-20261225.md` | 更新默认状态、证据与已知边界 |
| `docs/implementation/r710_implementation_binding.csv` R2-ICD-015 | evidence/notes 注明 default-enabled 及本文件；sha、status、NOT_RUN 未改 |
| `v040-f04-wait-wiring`; `v040-f04-wait-ack-retire`; `v040-r710-gap-closure-round10`; `r710-binding-readiness`; `r710-owner-decision-packet` | 各加 default-enable 后补指向本文件；原文的“默认关闭”保留为快照 |
| 本文件 | 默认启用的结论、边界与验证记录 |

## 验证（cwd = `/Volumes/MacData/CyxiaOS/v0.4.0`）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-kernel-core --test v040_ipc_wait --test v040_ipc_wait_bridge --test v040_ipc_wait_wiring --test v040_ipc_blocking --locked --offline` | 0 | 19 + 12 + 4 + 5 = 40 passed，0 failed |
| `CYXIA_STARTUP_CATALOG_DIR=$PWD/target/tmp/ipc-check-catalog git cyx-run cargo check --locked --offline -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat`（default features，无 `--features`） | 0 | Finished dev；23 warnings；JSON kernel artifact 的 features 含 `v040-ipc-wait-bridge-trial`；0 error |
| 同上但不设 `CYXIA_STARTUP_CATALOG_DIR`（普通 default） | 0 | Finished dev；46 warnings；未选 catalog signed 模块 |
| `git cyx-run cargo test --workspace --locked --offline` | 0 | 354 条 test result 全 ok；4137 passed，0 failed，1 ignored |
| `python3 -B -m unittest` 的 6 个受影响 host 模块（a09 x3、linux_process_native_ci、f02_linux_default、r710_implementation_binding） | 0 | 2 + 7 + 5 + 8 + 4 + 19 passed，0 failed |
| `PYTHONPATH=tools:tests/host:. python3 -B -m unittest tests.host.test_v0303_realtime_default` | 0 | 79 passed，0 failed |
| `python3 -B tools/test_v19_native_security_source.py` | 0 | 59 passed，0 failed |
| `python3 -B tools/verify_r710_implementation_binding.py` | 0 | `STATIC_BINDING_GUARD_PASS`；89/89 ledger，bound=1 / unbound=88；runtime NOT_RUN，formal false |
| `python3 -B docs/design/v0.4/r7.10/verify_r710.py` | 0 | 静态设计自检 exit 0（design 未被本切片修改） |

## 限制 / 未运行

- 设计仍 Proposed；verification_matrix 527 行仍 NOT_RUN，无 R7-* 正式 PASS，无 QEMU/EL0/native 运行。
- 2026-12-25 owner packet 中“默认关闭、不是默认启用”的 Q1 是当时决策记录；本轮为 lead
  指定的新 slice（owner 可 revert），未改 owner packet 原文，本文件即后续状态说明。
- 无 WaitEnroll/CancelWait/CompletionPoll 的 syscall 入口；无 F02 park/notify、F09 timer。
