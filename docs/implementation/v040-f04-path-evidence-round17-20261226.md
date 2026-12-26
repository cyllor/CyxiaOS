# V0.4.0 / R7.10 F04 — 真实 `Objects::receive` 的 host/feature 可执行路径证据（第17轮，2026-12-26）

- 工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`；分支 `work/v0.4.0-20261225`；HEAD `695dc371`。
  沿用已有未提交改动，未 revert / commit。
- 设计仍 `Proposed` / `runtime_status=NOT_RUN` / `formal_verdict=false`；
  `verification_matrix` 读取时 527/527 `NOT_RUN`。ledger 本轮未改（读取时
  `BOUND=3 / UNBOUND=86`，含 F13 并发行；89 行 `verification_status` 全 `NOT_RUN`）。
- 本轮只新增：本文件、`tests/host/test_r710_f04_receive_path.py`、
  `tests/host/r710_f04_receive_path_harness.rs.in`。未改生产 Rust 源、
  `kernel/Cargo.toml`、`docs/design/**`、ledger 或其他 lane。

## 结论

D1/Q4 的“真实 `Objects::receive` 路径证据”现在有一个**可执行的 host/feature 版本**：
把当前树里的 `Objects::receive`（连同 `new` / `route_slot` / `check_epoch` / `route`）
函数体逐字抽出，和真实的 `DirectionalEndpoint`、`RecvWaitBridge`、`WaitModel` 源一起用
`rustc --test` 编译并运行；feature 开、关各编译运行一次。它不是 source-level grep，
也不是 QEMU/EL0/native 证据，**不产生 R7 正式 PASS，不改变任何 NOT_RUN**。
是否把它接受为 Q4 门槛证据，由 lead / owner 判定。

## 新增文件与做法

- `tests/host/test_r710_f04_receive_path.py`：3 个 unittest。运行期从当前源码抽取、填模板、
  `rustc --edition=2024 --test` 编译两次（带/不带
  `--cfg feature="v040-ipc-wait-bridge-trial"`）并 `--test-threads=1` 执行。
- `tests/host/r710_f04_receive_path_harness.rs.in`：占位模板（`/*__RECEIVE__*/` 等），
  由 Python 用当前源码填充后写入 `tempfile.TemporaryDirectory`，不落盘到仓库。
- 抽取内容（逐字、非重写）：
  - `kernel/src/arch/aarch64/production/signed_syscalls.rs` 的
    `Objects::{new, route_slot, check_epoch, route, receive}`（`receive` 现
    :313-422；`#[cfg(feature = "...")]` 原样保留）；
  - `crates/kernel-core/src/security/ipc_receive_v3.rs` 的 `pub mod svc` 之前部分
    （`DirectionalEndpoint<1>`、`ReceiveTicket`、`reserve_receive_wait`、
    `finish_copy`、`ack` 等真实源）；
  - `ipc_wait_v040.rs`、`ipc_wait_bridge_v040.rs` 全文（真实 `WaitModel<1,1>` /
    `RecvWaitBridge<1,1>`）；
  - `control_rpc_v1.rs` 的 `pub enum Error`（保持原 errno 数值）。
- 仅测试内追加的只读观测：在 `ipc_receive_v3` 模块内追加
  `DirectionalEndpoint::harness_hi()` / `harness_retired()`，用于断言 `hi` / `retired`
  没被消耗；生产源码未改，没有 `cfg(test)` seam。
- host mock（明确非真实硬件路径）：`Identity`、`NativeRole` / `SignedCaller`、
  `ObjectGrant`、`registered_role_abi`（恒 `Some(3)`）、`role_asid`、
  `VerifiedSpan`（`verify_signed` 只校验 write/length；`copy_out_and_check` 的
  Exact / Inexact / Fault 由测试控制）、调用方传入的 `now`。测试循环手工重放 receive，
  等价于 resident 的“让出后重试”，不是 scheduler/timer。
- 未经过：`dispatch`、SVC 解码、`permits`、真实页表 walk、真实 copyout、timer/IRQ。
- 提取/花括号扫描在源码结构漂移时会失败（有意 drift pin），不是 Rust parser。

## 覆盖（feature on：12 个 `#[test]`）

公共 5 个（feature 开/关都跑）：空队列 blocking 重试 `BLOCKED` 不取 seq/credit；
空队列超时（deadline 已到）不消耗 seq/credit 且之后的排队消息仍可投递；
非法 flags 与 flags=1 nonblocking 不变成等待；copyout 失败保留 ticket、重试成功才完成；
finish_copy 前 ACK 被 `Busy` 拒绝且不退休。

feature-on 7 个（`Objects::receive` 真实调用 `route.wait` / `route.queue`）：

- **空队列只 enroll 一次**：`BLOCKED` 后 `mapped_wait_ref(gen,1)==Some(1)`、
  `wait_generation=1`、`wait_count=1`、`completion_count=0`；相同 seq/deadline 多次
  重试仍为同一 wait_ref/generation；改 deadline 被 `Conflict` 拒绝；没有收到槽的 ACK 为
  `Stale` 且不退休。`enroll_blocking_recv` 只在 `reserve_receive_wait` 的 `Ok(None)` 分支调用。
- **消息先到不 enroll**：先 `queue.send` 再 blocking receive 成功，`wait_count=0`、
  `mapped_wait_ref=None`；nonblocking / 非法 flags 也不 enroll。
- **timeout 不消耗 seq/credit**：enroll 后到期返回 `Timeout (-6)`，wait 被
  `timeout_blocking_recv` 退休；`hi=0`、`retired=0`、credit=false、wait/completion 表空；
  同 seq 新 deadline 得到 `wait_ref=2 / wait_generation=2`，随后投递并完成。
  另一例：timeout 后直接投递不重新 enroll，只走原生收包，不产生 completion（无 map）。
- **finish_copy 成功才 complete**：copyout `Inexact/Fault` → `finish_copy(..., false)`
  → `Err(Fault)`，wait 仍 `Enrolled`、completion_count=0、队列仍 pending、credit 仍 held；
  之后 copyout 成功且 `finish_copy` 返回 `Ok(47)` 才 `complete_recv`，wait 变
  `Terminal(Completed)`，completion `outcome=47`、`acked=false`。
- **ACK 后退 retire**：成功投递后 `args[4]==2` ACK → `completion_held=false`、wait 表
  与 completion 表清空、`retired_completion_seq=1`、mapping 消失；重复 ACK 走原生
  retired-ACK 幂等返回 0；旧 seq replay 为 `Stale`；同一 bridge 继续服务 seq 2，得到
  `wait_ref=2 / wait_generation=2`（未重启 id）。

## feature 关旧行为（6 个 `#[test]`）

同一 harness 不带 feature cfg 编译：5 个公共测试 + 专属
`feature_off_keeps_the_legacy_blocked_timeout_and_ack_behavior`：空队列阻塞仍只返回
`BLOCKED`（重试），无 wait bridge 调用；超时仍为原生 `Timeout`；消息到达后正常投递、
ACK 退休、旧 seq 仍 `Stale`、seq 2 继续 `BLOCKED` 重试。feature-off 编译时
`Objects::receive` 中带 `#[cfg(feature = "...")]` 的 wait 块被 rustc 去掉。

## 验证（cwd=`/Volumes/MacData/CyxiaOS/v0.4.0`）

| 命令 | exit | 结果 |
|---|---:|---|
| `python3 -B -m unittest tests.host.test_r710_f04_receive_path -v` | 0 | 3 unittest OK；rust feature-on **12 passed / 0 failed**，feature-off **6 passed / 0 failed**（共 18 个 Rust 测试） |
| `python3 -B -m unittest tests.host.test_r710_f04_waitenroll_binding -v` | 0 | 旧静态 guard 6 tests OK |
| `git cyx-run cargo test -p cyxia-kernel-core --test v040_ipc_blocking --test v040_ipc_wait --test v040_ipc_wait_bridge --test v040_ipc_wait_wiring --locked --offline` | 0 | 旧相关 host Rust tests：**6 + 20 + 12 + 4 = 42 passed**，0 failed |
| `python3 -m py_compile tests/host/test_r710_f04_receive_path.py` | 0 | 语法通过 |
| `git diff --check` | 0 | 无输出（新文件另查无尾随空白） |

附注：本轮也跑了 `python3 -B tools/verify_r710_implementation_binding.py`，exit 1；报错仅为
并发的 F13 lane 的 `R2-ICD-053` source/dependency sha256 不匹配（
`cap_validate_bridge_v040.rs`、`cap_record_v3.rs`、`signed_control.rs`），
未报 `R2-ICD-015`/`R2-ICD-018`；本轮三文件不涉及该 sha。未把它计入通过证据。

## 仍未证明 / 剩余

- 不是 QEMU / EL0 / AArch64 native：无真实用户态 SVC、页表 walk、copyout / 物理内存、
  timer/IRQ、调度或并发；`VerifiedSpan` 与 copyout 结果是 host mock。
- 无 F02 park/notify、无 F09 timer、无 F12 completion；无 CompletionPoll / CancelWait、
  无用户可见 wait_ref/wait_generation，未改 syscall 号/flags/ABI；不覆盖 stream、retained_refs、
  ACK-OLD；不宣称完整 F04。
- `registered_role_abi` 被 mock 为 `Some(3)`；`route()` 的真实授权检查在本 harness 中不生效。
- `verification_status` 仍 `NOT_RUN`；527 行仍 `NOT_RUN`；formal_verdict=false；
  ledger evidence 未改（是否把本文件加入 ledger 由 lead 决定）。
- 本轮未跑 QEMU/EL0/native、全 workspace cargo、AArch64 catalog `cargo check`。
