# R7.10 F04.ResultAck — 窄范围 implementation binding（2026-12-26）

> **第16轮 owner 裁决后补（2026-12-26）：** owner 在
> `v040-owner-decisions-20261226.md` D1 中批准现有两个 BOUND 行的窄 scope（含本行
> `F04.ResultAck`；Q1 接受当前 default-enabled 状态、不 revert；Q2=`Objects::receive`；
> Q3=窄 scope；Q4=host/feature 证据门槛；Q5=lead 记录）。该签字**不改变**
> `verification_status=NOT_RUN` / 527 行 `NOT_RUN`，也不补足真实 `Objects::receive`
> 路径证据（仍欠）；下文“没有本轮 owner 签字记录”为当时快照。汇总见
> `v040-f04-owner-signoff-round16-20261226.md`。

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`。
本 slice 依据 lead 2026-12-26 的指令，按与 `F04.WaitEnroll` 相同的窄 scope 标准，把
R2-ICD-018 `F04.ResultAck` 的 binding 字段落账。**这不是完整 F04.ResultAck 或完整
F04.ResultAck 语义的实现声明**；设计仍 Proposed，verification 仍 NOT_RUN，无 formal
PASS；未新增 syscall/ABI/参数，未改 Rust。

## 审计结论

按 `r710-next-bound-candidate-20261226.md` 的判定：窄 scope 内 delivery identity
`(endpoint_generation, recv_seq)`、native 单槽 ACK、trial bridge ACK 与退休三段在
host 模型和源码上对得上；但 `stream_*` 三字段、`retained_refs` 输出、任意永久幂等与
ACK-OLD 都没有实现。若把行级 BOUND 读作整行 `F04.ResultAck` 语义已实现，则构成过度
声明，应保持 UNBOUND。本 slice 因此只在 evidence/notes/本文明确排除范围后落账，
不勾选未覆盖字段，`freeze_status` 与 `verification_status` 不变。

## 决策

- 依据 `r710-next-bound-candidate-20261226.md` 的评估：signed `Syscall::IpcRecv`（0x31）
  flags=2、非 stream、单接收槽的 copy-receive ACK 段，与 WaitEnroll 共用同一个
  `Objects::receive` 入口和同一个默认启用的 `v040-ipc-wait-bridge-trial` gate；本轮
  只把这一窄段落账为 BOUND。
- 只改 binding 字段；`logical_input` / `logical_output`、语义、错误类、mandatory case
  集合、`freeze_status` 与历史 `r79_selection_contract` 均不变。`status` 的
  `Proposed / BOUND` 是 binding 状态，不是 Implemented / PASS。
- 上一轮 owner packet Q3 的“不连带绑定 ResultAck”只约束 WaitEnroll 那次的 scope
  决定；本轮 ResultAck 窄 scope 由 lead 的指令给出，与 WaitEnroll 同规格。此为工程
  决策推定，不是 owner 签字或运行证据，owner 可回退。

## 窄 scope（本行 BOUND 只覆盖这些）

1. catalog signed `Syscall::IpcRecv`（0x31）preflight 强制 `x4 == 2`（flags=2）、
   `x1 == x2 == x3 == 0`、`x5 != 0`：
   `crates/kernel-core/src/security/syscall_v3.rs:254-265`。
2. `Objects::receive` 的 ACK 分支：
   `kernel/src/arch/aarch64/production/signed_syscalls.rs:317-341`（`:313 fn receive`）。
   先 `route.queue.ack(...)`（`:318-327`，native 单接收槽 ACK）；成功后，仅当
   `#[cfg(feature = "v040-ipc-wait-bridge-trial")]` 且该
   `(endpoint_generation, recv_seq)` 有 bridge mapping（`:328-329`）时，调用
   `RecvWaitBridge::acknowledge_and_retire`（`:336-339`）。
3. `DirectionalEndpoint::ack`：`crates/kernel-core/src/security/ipc_receive_v3.rs:453-479`。
   仅实际 holder / 当前 generation / Done 槽可 ACK；释放 completion credit、清接收槽、
   `retired = seq`。同一“最新 retired seq”幂等（`:435-437,461-463`）；未 DONE →
   Busy，其他旧 seq → Stale。
4. `RecvWaitBridge::acknowledge_and_retire`：
   `crates/kernel-core/src/security/ipc_wait_bridge_v040.rs:300-316`。构造
   `DeliveryRef { endpoint_generation, completion_seq: recv_seq }`（`:308-311`），
   依次 `WaitModel::acknowledge`（`crates/kernel-core/src/security/ipc_wait_v040.rs:695-708`）、
   `retire_acked_completion`（`:727-759`），成功后才清 mapping（`:314`）。
5. 只有 trial feature 的 mapped 子路径才建立/退回 WaitModel completion；nonblocking
   或 direct-queued receive 的 ACK 只走 native `queue.ack`，其 WaitModel 语义不在本
   BOUND 内。

## 明确不覆盖（不得据此声称完整）

- R5 stream 语义：`stream_binding`、`stream_generation`、`acked_seq`、StreamRecord、
  acked_through 水位、close ACK 都未接入且无对应字段；endpoint generation **不是**
  stream_generation。
- `retained_refs` 输出：`WaitModel::acknowledge` 只返回 `AckOutcome`，signed ACK 返回 0；
  没有显式的 retained_refs 输出。
- 任意同 generation/seq 的永久幂等：native 只对最新 retired seq 幂等，retired 推进后
  旧 seq 为 Stale。`ACK-OLD`（旧 generation 对 live new slot）也没有生产路径
  （`WaitModel::advance_generation` 无生产 caller）。
- 业务收据、完整结果、物理停止/回收：ACK 只退运输槽、credit 与 completion；不是这些
  事实的证明。
- 完整 F04.ResultAck、F04 全接口、F02 park/notify、F09 timer 等。
- 无 QEMU / EL0 / native / runner 运行证据；verification 仍全部 NOT_RUN，formal false。

## 合同 / 台账 / 测试位置

- `docs/design/v0.4/r7.10/interface_catalog.csv:19` R2-ICD-018：
  `implementation_symbol` `UNBOUND` → `Objects::receive`；
  `r710_selection_contract.actual_symbol` `null` → `Objects::receive`；
  `r710_selection_contract.binding` `UNBOUND` → `BOUND`；`status` → `Proposed / BOUND`。
  其余字段不变：`freeze_status=UNBOUND`，r79 历史列仍为 `actual_symbol=null` /
  `binding=UNBOUND`，21 个 mandatory case 不变。
- `docs/implementation/r710_implementation_binding.csv:19` R2-ICD-018：BOUND，
  symbol `Objects::receive`，source_path
  `kernel/src/arch/aarch64/production/signed_syscalls.rs`，sha256
  `cf042de0b9f466cc85e94128ef47a8f01eb7a1d34785496d211f1c0bf959685f`，
  verification_status `NOT_RUN`；evidence/notes 写明 narrow scope 与排除项。
- `docs/design/v0.4/r7.10/manifest.json`：只更新 `files` 中 `interface_catalog.csv` 的
  sha256/bytes（`2a722a10aa1e9c86683d9a5698a3977f6d708574f8f7aa84e2747c718289252a` /
  `449514`）；其余 33 个文件未改。
- `tests/host/test_r710_implementation_binding.py`：`bound=2 / unbound=87`、
  `catalog_implementation_symbol=2`；两行 BOUND 共用 symbol/source 规则并校验 sha 与
  真实文件一致；新增 ResultAck 窄 scope 断言。

## 证据

- host 协议模型（不编译、不经过 `Objects::receive`）：
  `crates/kernel-core/tests/v040_ipc_wait_wiring.rs:41`（4 tests，含 seq 1..4 的
  native ACK → `acknowledge_and_retire` 循环）、
  `crates/kernel-core/tests/v040_ipc_wait_bridge.rs:494,571`（12 tests）、
  `crates/kernel-core/tests/v040_ipc_wait.rs:558,702,751,815`（19 tests）。
- 这些测试只证明 host 模型生命周期与 mapping 语义，不是 kernel 接线或运行证据。
- `signed_syscalls.rs` 的 sha256 在本轮前后均为
  `cf042de0b9f466cc85e94128ef47a8f01eb7a1d34785496d211f1c0bf959685f`；sha 只钉这一文件，
  bridge/model/receive/Cargo 不在台账 sha 内（与 WaitEnroll 相同的追溯缺口）。

## 本轮验证（cwd=/Volumes/MacData/CyxiaOS/v0.4.0）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-kernel-core --test v040_ipc_wait --test v040_ipc_wait_bridge --test v040_ipc_wait_wiring --locked --offline` | 0 | 19 + 12 + 4 = 35 passed，0 failed |
| `python3 -B tools/verify_r710_implementation_binding.py` | 0 | `STATIC_BINDING_GUARD_PASS`；interfaces=89 ledger=89 **bound=2 unbound=87**；runtime NOT_RUN，formal false |
| `python3 -B -m unittest tests.host.test_r710_implementation_binding` | 0 | Ran 20 tests，OK |
| `python3 -B docs/design/v0.4/r7.10/verify_r710.py` | 0 | `STATIC_DESIGN_SELF_CHECK_PASS`；runtime NOT_RUN，formal false |
| manifest 34 files sha256/bytes 自检 | 0 | 34 files，0 失配 |

## 风险 / 回退

- 静态 guard 只证明 symbol/sha/字段自洽，不证明语义；接口级 `BOUND` 枚举没有 scope
  字段，窄 scope 只在 evidence/notes 与本文件，存在被读成完整 ResultAck 已实现的
  治理级风险（与 WaitEnroll 相同）。
- 没有 QEMU/EL0/真实 `Objects::receive` 路径证据，也没有本轮 owner 签字记录；所有
  R7-* 正式 case 仍非 PASS。
- 回退只需恢复本 slice 的 binding 字段、ledger/manifest 的对应值并回退测试与本文；
  候选模型与设计语义不动。
