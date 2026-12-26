# V0.4.0 / R7.10 F04 wait bridge — ACK 后按 completion 退休（2026-12-26）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`。
设计 `docs/design/v0.4/r7.10` 仍 **Proposed / NOT_RUN**；本文件是默认关闭 trial
`v040-ipc-wait-bridge-trial` 内的候选生命周期修复，不是门提升。未新增 syscall 号、
wire 字段或 ABI；未改 `docs/design`。

> 2026-12-26 再更新：该 trial 已加入 default（仅 catalog signed 构建实际编译；owner 可
> revert），见 `v040-f04-wait-default-enable-20261226.md`；下文“默认关闭”为当时记录。

## 结论

上一轮 `v040-f04-wait-wiring-20261225.md` 边界 1（ACK 后
`route.wait = RecvWaitBridge::new(generation)` 整桥重建，会重置 wait_ref /
wait_generation 并丢 sticky completion）已改为 **只退休被 ACK 的那一个 completion 与其
terminal wait，桥本身继续存在**：

- `WaitModel::retire_acked_completion(delivery)`：`crates/kernel-core/src/security/ipc_wait_v040.rs:727`。
- `RecvWaitBridge::acknowledge_and_retire(endpoint_generation, recv_seq)`：
  `crates/kernel-core/src/security/ipc_wait_bridge_v040.rs:300`（先 model
  `acknowledge`、再 `retire_acked_completion`、成功后清对应 mapping）。
- signed ACK 分支不再 `new`：`kernel/src/arch/aarch64/production/signed_syscalls.rs:328-340`
  在 native `queue.ack` 成功后，若 `(generation, args[5])` 有 mapping 才调用
  `acknowledge_and_retire`（与旧代码同一 guard）。重复 native ACK 由 endpoint 的
  `is_retired_ack` 早返 Ok，credit closure 不再跑，映射已移除所以不再进 bridge。

## 语义 / 可证明边界

- **只退已 ACK**：`retire_acked_completion` 先要求 completion 存在且 `acked == true`；
  未 ACK → `Error::Busy`，fact 保留且仍可 `poll`、仍可 `acknowledge`（不丢未知/无丢弃）。
- **只退当前/连续前缀**：若仍存有更小 seq 的 completion fact，或仍有 Enrolled wait
  的 `expected_completion_seq <= seq` → `Busy`，不改任何状态（watermark 是连续前缀，
  避免把仍保留的工作饿死）。未知 seq / 旧代际 → `Stale`，0 → `Format`。
- 成功后：删除该 completion 槽、删除 `expected_completion_seq == seq` 的全部 terminal
  wait 槽、`retired_completion_seq` 至少推进到 seq。旧 wait 的
  `wait_ref`/`wait_generation` 已不在表里 → cancel/complete 等 `Stale`；旧 seq
  `enroll`/`complete`/`acknowledge` 重放 → `Stale`（watermark 拦住；wait 已删）。
- 其他 completion/wait 不动；退休前 exact `complete`（同 outcome）与
  `acknowledge` 的幂等、`poll` 可见性保持原语义（`retire_completion_through` 未改）。
- **容量**：`WAITS=1, COMPLETIONS=1` 的槽都被释放，mapping 也清空；`next_wait_ref`
  与 model `next_wait_generation` 单调前进不重置，同一桥可长期服务 seq 1..N，
  不需重建、不耗尽。`size_of::<RecvWaitBridge<1,1>>()` 仍 208 bytes。
- 仍只在 `v040-ipc-wait-bridge-trial`（默认关闭）下编译接线；无新 syscall/ABI。
  role fence 处的 `RecvWaitBridge::new` 仍保留：队列已 closed，任何 receive/ack
  已在 auth 处返回 `Stale`，该 route 不可再被调用（不是 ACK 路径）。

## 改动

| 文件 | 内容 |
|---|---|
| `crates/kernel-core/src/security/ipc_wait_v040.rs` | 新增 `retire_acked_completion` 与模块文档条目 |
| `crates/kernel-core/src/security/ipc_wait_bridge_v040.rs` | 新增 `acknowledge_and_retire`；头部 ACK/映射说明更新 |
| `kernel/src/arch/aarch64/production/signed_syscalls.rs` | ACK 分支从 `new` 改为 `acknowledge_and_retire` |
| `crates/kernel-core/tests/v040_ipc_wait.rs` | +3 tests（16→19） |
| `crates/kernel-core/tests/v040_ipc_wait_bridge.rs` | +2 tests（10→12） |
| `crates/kernel-core/tests/v040_ipc_wait_wiring.rs` | 重写原 ACK reset 测试为同桥多 seq 退休测试（4） |
| `docs/implementation/v040-f04-wait-wiring-20261225.md` | 顶部标注边界 1 已由本文件修复 |

## 验证（cwd = `/Volumes/MacData/CyxiaOS/v0.4.0`）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-kernel-core --test v040_ipc_wait_wiring --test v040_ipc_wait --test v040_ipc_wait_bridge --test v040_ipc_blocking --locked --offline` | 0 | 5+19+12+4=40 passed，0 failed |
| `CYXIA_STARTUP_CATALOG_DIR=$PWD/target/tmp/ipc-check-catalog git cyx-run cargo check --locked --offline -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --features v040-ipc-wait-bridge-trial` | 0 | Finished；23 warnings |
| 同上去掉 `--features ...`（默认路径） | 0 | Finished；23 warnings |
| `rustfmt --edition 2024 --check <上述 4 个源/测试文件 + signed_syscalls.rs>` | 0 | 通过 |

## 仍缺 / 未运行

- 仍是候选 host 模型 + feature cargo check；无 QEMU、EL0、runner 执行、并发内存序
  或 native 证据，设计仍 Proposed / NOT_RUN，不能称正式 PASS/binding。
- 无 F02 park/notify、F09 timer、F04.WaitEnroll/CancelWait/CompletionPoll 入口；
  cancel 仍未接。`retired_completion_seq` 仍由本轮 ACK 路径按序推进（native 单槽
  按 `hi+1` 接收，故 ACK 顺序即是连续前缀）。
- `retire_acked_completion` 在“顺序 ACK 的 owner 路径”内使用；若未来 owner 乱序 ACK，
  更小 fact 仍在时会 `Busy`（安全拒绝，不丢）。
