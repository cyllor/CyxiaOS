# F02 OW06：settlement Recovery grant 250 µs measured headroom

状态：实现 + 宿主验证；**未改设计册、manifest、verifier 或 Chromium 来源绑定；未做 native QEMU 复跑**。
设计包仍为 `version=V0.30.3`、`revision=consolidated-r1`、`status=Proposed`，
`formal_gates={G0: REVIEW_PENDING, G1: NOT_READY, G2: NOT_RUN, G3: NOT_RUN, G4-QEMU: NOT_RUN, G5-ARCH: NOT_RUN}`，
`formal_MODEL_CHECK=NOT_RUN`，`runtime_tests_executed=false`。

## 证据与根因校正

- 诊断报告 `CyxiaOS_问题诊断_20261219T110356Z_e8_O1O2_host.md` §3.1 / §4.2 记录：
  - cc8 attempt 1：`V020_SIGNED_RESIDENT_OVERRUN a=0 b=119381 c=100000`
    （`/Volumes/MacData/CyxiaOS/v0.30.3/tmp/diag_cc8_arena1/trial/guest/serial.txt:93`）；
  - e8 attempt 1：`V020_SIGNED_RESIDENT_OVERRUN a=0 b=111724 c=100000`
    （`/Volumes/MacData/CyxiaOS/v0.30.3/tmp/ow_e8_arena_art/trial/guest/serial.txt:91`）。
- 该 `c=100000` grant 对应 **`SETTLEMENT_CPU_NS=100_000`** 的
  `settle_pending_business` Recovery grant（actor 0，`reserve_kernel_with_wall(0,
  Class::Recovery, SETTLEMENT_CPU_NS, SETTLEMENT_WALL_NS, start.wall)`），
  **不是** console quota；console 使用 `Class::Coordination` 与 `console_turn_quota()` 的
  `CONSOLE_TURN_NS`/`MIN_CONSOLE_TURN_NS` 计算，其配额与这个 `100_000` 不等。
- 旧值下实际 111,724 / 119,381 ns 超过 100,000 ns，经 `Budget::settle_observing` 的
  `receipt.actual_ns > grant.reserved_ns()` 返回 `Fault::Budget`，并在 serial 输出
  `V020_SIGNED_RESIDENT_OVERRUN`。这是既有 flake（cc8 同 kernel attempt 1 失败、attempt 2 通过），
  与 O1/O2 无关。
- `SETTLEMENT_WALL_NS=2_000_000` 未变；500 µs Decision、O1/O2、`queue_activity`、
  `CONSOLE_*`、verifier、设计册/manifest 全部未动。

## 实现

### `kernel/src/arch/aarch64/production/signed_resident.rs`

- `SETTLEMENT_CPU_NS`：`100_000` → **`250_000`**。
  - 观测最大 `119_381` 的 **2.09×** headroom；`250_000` ns 仍仅占 Recovery class
    `8_000_000` ns / 100 ms 的 **3.125%**。
  - 单 turn 仍最多一个 `settle_pending_business` grant、一次 `settlement_recovery_step`；
    没有在已预付 turn 内追加循环或额外工作。
- checkpoint：`used >= SETTLEMENT_CPU_NS / 2` 逻辑保留；半额 = `125_000` ns，仍高于观测最大
  `119_381` ns（且低于 `250_000` grant），因此测量值不会被半额 checkpoint 提前中止；
  `now_ns() >= grant.deadline_ns()` 分支、`SETTLEMENT_WALL_NS` 门槛与 2 ms wall margin 均不变。
- 失败闭合完全保留：
  - `budget.settle(grant, start, 0)?` 先于 `settlement_recovery_complete`，实际值照实入账、
    不截断不豁免；
  - `receipt.actual_ns > grant.reserved_ns()` → `Fault::Budget { actor, used, prepaid }`；
  - `receipt.overrun || receipt.crossed_window` → `Fault::Deadline { actor, ended, deadline }`；
  - Exhausted 仍 defer（不 reserve、不发布 receipt），`Busy`/`Unknown` 仍保留 custody 并等待重试。
- 注释记录上述证据、2.09× 计算、Recovery 占比与半额 checkpoint 关系（pin 在测试中）。

## 测试与命令

工作树：`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-ow06-settlement-headroom`；
分支 `work/v0303-f02-ow06-settlement-headroom`；起点 `e8eebe17793b532a7dcd42b11abd457774b07b94`。

| 命令（工作树内，`git cyx-run`） | 退出码 | 结果 |
| --- | --- | --- |
| `env RUSTC=... PYTHONPATH=tools:tests/host:. python3 -B -m unittest tests.host.test_f02_settlement_headroom -v` | 0 | 3 tests OK；内置 Rust harness **6 passed** |
| `... test_signed_scheduler_settlement test_signed_console_retry test_signed_recovery_admission test_f02_settlement_headroom` | 0 | 11 tests OK；Rust 子 harness 7 / 17 / 6 cases 全过 |
| 相关 host 批次 A（coordination_pacing, startup_debits, signed_runtime_recovery, signed_resident_fence, settlement_wake_handshake, realtime_worker_settlement, f02_rt_media_topup_recovery, f02_media_recovery_headroom, f02_rt_evidence_drain, f02_linux_trial_coord_overrun） | 0 | 30 tests OK（含 17 个 realtime worker settlement cases） |
| 相关 host 批次 B（startup_decision_budget, signed_console_turn, signed_control_snapshot, native_arena_recovery, native_fork_recovery, native_legacy_recovery, signed_startup_wait, process_vm_owner, scratch_read_pause） | 1（环境） | 26 tests OK；仅 `test_signed_console_turn` setUpClass 报共享 target uplift/deps rlib 非硬链环境错误（OW01 报告同项）。按同法对 target rlib 做硬链后重跑 `test_signed_console_turn` → 2 tests OK（exit 0） |
| `git cyx-run cargo fmt --all -- --check` | 0 | 无格式改动 |
| `git diff --check` | 0 | 无空白错误 |

### 新测试：`tests/host/test_f02_settlement_headroom.py`

编译实际生产 `settle_pending_business`、`next_boundary` 与真实 `Cpu0BudgetLedger`，仅时钟、
settlement service 工作量与 completion sink 为确定性 host seam：
Python 3 个测试 + 内置 Rust harness 6 个用例：

1. `measured_runtime_arena_settlements_are_admitted_by_the_250us_grant`：
   `SETTLEMENT_CPU_NS == 250_000`、`SETTLEMENT_WALL_NS == 2_000_000`、半额 `125_000 > 119_381`；
   用生产 `settle_pending_business` 实际接纳 `111_724` 与 `119_381`，ledger 精确入账、不
   `ordinary_closed`、completion 发布一次。
2. `exact_grant_boundary_is_admitted_and_one_nanosecond_past_is_fail_closed`：
   精确 `250_000` 接纳；`250_001` 返回 `Fault::Budget { used: 250_001, prepaid: 250_000 }`、
   ledger `overrun=true` 并 `ordinary_closed`、不发布 completion、custody 保留、后续
   Coordination 准入被 `Error::Denied` 拒绝。
3. `old_100us_grant_still_rejects_every_measured_actual`：用旧 `100_000` grant 在真实 ledger
   结算 111,724 / 119,381，仍 `Fault::Budget` + `overrun` + `ordinary_closed`；旧失败不改判。
4. `half_grant_checkpoint_still_bounds_recovery_before_completion`：`111_724`/`119_381`/
   `124_999` 过 checkpoint 并完成；`125_000`/`125_001` checkpoint `Busy` 中止 completion，
   但 grant 仍照实结算。
5. `wall_deadline_still_faults_closed_without_completion`：wall 超 `SETTLEMENT_WALL_NS`
   仍 `Fault::Deadline`、无 completion、ledger closed。
6. `wall_margin_guard_and_single_grant_per_turn_are_unchanged`：窗口剩余 `< 2 ms` 不 reserve；
   恰好 `2 ms` 才 grant；每次调用仍仅 1 个 grant。

Python 另外 pin 生产常量、rationale 注释（119381/111724/100_000/250_000/2.09x）及
`settle_observing`/`settle_pending_business` 的 fail-closed 源码分支未被改写。

## 残余 / 未完成项

- **SG-1 Chromium 来源绑定漂移（需 lead 按 `e8eebe17` 模式统一 rebind）**：
  `signed_resident.rs` SHA-256 `409c456420ee5216146df8a5c45a08d06f90963874b014a53f89d4c1bb3f4bef`
  → `d8661a9d62a1639e4e92ad3c1f938979b23f4656350619103417d0ef371e4844`。
  `ports/chromium/sandbox_profiles.json` 仍 pin 旧 digest，`test_chromium_binding_freshness`
  报 `Native reference changed: kernel/src/arch/aarch64/production/signed_resident.rs`；
  本 lane 按指令未改 design/manifest/ports 绑定链（与 OW01/OW02 只留源码、由 lead 单独
  rebind 的流程一致）。
- **未做 native QEMU 复跑**：本机 macOS arm64，无法直接运行 x86-64 Linux artifact；本改动只
  经确定性 host harness + 真实 ledger 验证，不构成 runtime-arena native 通过证据。
- `250_000 ns` 是 measured admission headroom，**不是 WCET 声明**；硬件/实体最坏界仍未建立。
- 诊断报告 §6.3 的“console 100,000 ns 超支”措辞需按本报告根因校正为 settlement Recovery
  grant；console grant 本身未改。
- 同头并发的 OW05 evidence starvation 是另一条独立路径（`queue_activity`），未在本 lane
  变动；两者需分别重跑 native 才可评估 runtime-arena / RT 的最终结果。
- 旧失败记录（cc8 119,381 / e8 111,724 的 `V020_SIGNED_RESIDENT_OVERRUN ... c=100000`）保留，
  未被重分类或改写。
