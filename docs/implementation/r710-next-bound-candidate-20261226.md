# R7.10 下一个最小 BOUND 候选评估：F04.ResultAck（R2-ICD-018）

2026-12-26；工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支
`work/v0.4.0-20261225`，HEAD `695dc371`。本轮**只新增本评估文件**：未改
`docs/design` 主合同、interface_catalog、ledger、manifest 或 Rust 代码。设计仍
Proposed，所有 verification 仍 NOT_RUN；未新增 syscall/ABI/参数。

## 结论（可/不可 BOUND）

- **可作为与 F04.WaitEnroll 同规格的窄-scope BOUND 候选（建议 owner 按同一标准
  签后落账）；不可宣称完整 F04.ResultAck 已实现。**
- 窄 scope 仅指：catalog signed `Syscall::IpcRecv` 的 **0x31 flags=2**、非 stream、
  单接收槽、copy-receive 的 ACK 段：`Objects::receive` → `DirectionalEndpoint::ack`
  （原生槽 ACK，始终存在）→（仅 feature `v040-ipc-wait-bridge-trial` 且该
  `(generation, recv_seq)` 有 bridge mapping）`RecvWaitBridge::acknowledge_and_retire`
  → `WaitModel::acknowledge` → `WaitModel::retire_acked_completion`。它和 WaitEnroll
  共用同一个 `Objects::receive` 入口、同一个默认关闭 trial；不新增 syscall/ABI。
- **不能 BOUND 的部分（完整 row 视角）：** R5 stream ACK（`stream_binding`、
  `stream_generation`、`acked_seq`/acked 水位、StreamRecord、close ACK）、
  `retained_refs` 输出、业务收据/物理停止、旧 generation 对 live new slot
  （ACK-OLD）、并发 stream ACK 等。若 owner 要求 BOUND 覆盖该 row 的完整语义：
  **不可 BOUND，应保持 UNBOUND。**

## 合同与设计证据

| 位置 | 内容 |
|---|---|
| `docs/design/v0.4/r7.10/interface_catalog.csv:19` | R2-ICD-018：输入 `delivery:Ref;stream_binding:Optional<Ref>;stream_generation:Optional<Gen>;acked_seq:Optional<Count>` → 输出 `state:Enum;retained_refs:BoundedList<Ref>`；boundary 含“同一 stream generation/seq 幂等 ACK，只退对应运输引用，不等于完整结果或物理停止”；`status=Proposed / UNBOUND`、`r710_selection_contract.binding=UNBOUND`。 |
| `docs/design/v0.4/r7.10/18_ICD.md:61` | F04.SubmitAsync/CompletionPoll/ResultAck 映射“普通请求或已授权 stream 运输”；:66 明确 stream_gen/fixed_attempt/marker/close_gen/final_seq/retained_output 等条件。 |
| `docs/design/v0.4/r7.10/modules/F04_ABI_IPC.md:29` | 接口族：“F04.ResultAck \| 原交付身份 → 确认交付 \| 业务收据和物理回收由各自 owner 判定”。:65 STREAM 由 F04 持 StreamRecord/acked_through；:164 “ACK 仅回收对应运输槽/读者引用，不返仍被设备访问的 backing”。 |
| `docs/design/v0.4/r7.10/17_Common_Contracts.md:65` | `delivery_ref 是 F04 交付身份`（只有名称，无冻结字段 schema）；:72 delivery 是“F04 确认交付给当前合法消费者；不清空 UNKNOWN”。 |
| `docs/design/v0.30.3/分册/F04_系统调用与IPC.md:74` | 每 endpoint generation 的 `recv_seq` 从 1 严格递增；一份固定接收槽。:76 ACK：仍用 0x31，flags=2，recv_seq=原 DONE 序号，x1–x3=0，x4=2；实际 holder/当前代际；清槽、推进 retired、释放完成 credit；已退休 seq 幂等，未 DONE→E_BUSY；其他旧接收请求 E_STALE。 |

## 映射判定（native recv ACK ↔ F04.ResultAck）

**成立的（仅非 stream recv 路径，候选级）：**

- identity：`WaitModel::DeliveryRef { endpoint_generation, completion_seq }`
  （`crates/kernel-core/src/security/ipc_wait_v040.rs:79-85`）就是 native 的
  `(endpoint_generation, recv_seq)`；bridge 注释“The delivery identity is that
  generation plus seq”（`.../ipc_wait_bridge_v040.rs:24-25`），
  `acknowledge_and_retire` 直接构造 `DeliveryRef{endpoint_generation, completion_seq: recv_seq}`
  （`:308-312`）。`recv_seq` 是每 endpoint generation 严格递增的 DONE 序号。**在该
  路径内**是 1:1 候选映射（`delivery:Ref` 的设计字段未冻结，见上）。
- native ACK：0x31 flags=2 的 preflight 强制 `x4==2 && x1==x2==x3==0 && x5!=0`
  （`crates/kernel-core/src/security/syscall_v3.rs:254-265`）；signed 分支见
  `kernel/src/arch/aarch64/production/signed_syscalls.rs:313-341`（ACK 分支
  :317-341；`queue.ack` :319-327；trial bridge :328-340）。
  `DirectionalEndpoint::ack`（`crates/kernel-core/src/security/ipc_receive_v3.rs:453-479`）
  只清该接收槽、`retired=seq`、释放 completion credit；`is_retired_ack`
  (`:435-437`) 使最近 retired seq 幂等返回；未 DONE→Busy，其他旧 seq→Stale
  （与 v0.30.3:76 一致）。这正是“只退对应运输引用（槽/credit），不是结果或
  物理停止”。
- WaitModel：`acknowledge` 只置 `acked` 并返回 `AckOutcome::{Acked,AlreadyAcked}`
  （`ipc_wait_v040.rs:690-708`）；`retire_acked_completion` 只删该 completion 及其
  terminal waits、推进 watermark（`:727-759`）；bridge
  `acknowledge_and_retire` 先 acknowledge、再 retire、成功后才清 mapping
  （`ipc_wait_bridge_v040.rs:300-316`）。模型测试确认 ACK 不改 outcome/order/
  released_wait 且幂等（`crates/kernel-core/tests/v040_ipc_wait.rs:558-608`）。
- ACK wiring：`v040_ipc_wait_wiring.rs:40-119` 对 seq 1..4 逐轮 enroll → send →
  finish_copy → complete → native ack → `acknowledge_and_retire`；验证每次只退
  对应 completion、bridge 复用不重置 WaitRef/wait_generation、旧 seq replay 全
  Stale、重复 native ACK 不再调 credit closure。bridge 级测试
  `v040_ipc_wait_bridge.rs:494-568,571-588` 覆盖 ACK/退休与无 mapping 的 Stale。

**缺口（BOUND 行不得暗示这些已覆盖）：**

1. **stream 三字段**：signed route 没有 `StreamRecord`、`stream_generation`、
   `acked_through`/关闭 ACK/acked_seq 水位；bridge mapping 只有
   `(endpoint_generation, recv_seq)`（`ipc_wait_bridge_v040.rs:84-90,145-157`）。
   endpoint generation **不是** stream_generation，不能互相等价。
2. **`retained_refs`**：`WaitModel::acknowledge` 只返回 `AckOutcome`，没有 ref list，
   syscall 仍返回 0。该字段只在 catalog 有字面定义。非 stream copy receive 可说
   “无保留的运输引用”（可推想为空表），但实现没有显式输出，不能勾选该输出契约。
3. **幂等边界**：native 只对**最新 retired seq** 幂等；再推进 retired 后旧 seq →
   Stale。不能宣称“任意同 generation/seq 永久幂等”。
4. **ACK-OLD 缺实际路径**：signed route 的 endpoint generation 固定为 boot_epoch；
   `WaitModel::advance_generation`（`ipc_wait_v040.rs:296-314`）只有 host 测试
   caller，无生产 caller。旧代际 ACK 对 live new slot 的场境 UNBOUND。
5. **同名语义另有候选**：`crates/kernel-core/src/security/buffer_transfer_v040.rs:1093-1110`
   `TransferModel::ack` 的注释也写 `F04.ResultAck`。不能把整个 interface 归给
   WaitModel 一侧；本轮只建议 narrow wait/recv 子路径。
6. **trial 子路径**：`signed_syscalls.rs:328-340` 是 `#[cfg(feature)]` +
   `mapped_wait_ref(...).is_some()` 才调用 bridge。默认构建、nonblocking 或
   direct-queued receive 的 0x31 ACK 只走 native `queue.ack`，不建 WaitModel
   completion；无 QEMU/EL0/native trace，`verification_status` 必须仍 NOT_RUN。
7. **未获 owner 新授权**：`r710-owner-decision-packet-20261225.md` 的 Q3 明确
   WaitEnroll 窄绑定“不连带绑定 CompletionPoll/CancelWait/ResultAck”。这是下一次
   owner scope 决定，不能沿用既有签字。

## 若 owner 接受同一窄 scope：建议字段（**本轮未改**）

| 文件 / 字段 | 现值 | 建议 |
|---|---|---|
| `docs/design/v0.4/r7.10/interface_catalog.csv:19` `implementation_symbol` | UNBOUND | `Objects::receive` |
| 同上 `status` | `Proposed / UNBOUND` | `Proposed / BOUND` |
| 同上 `r710_selection_contract.actual_symbol` / `.binding` | null / UNBOUND | `Objects::receive` / `BOUND` |
| 同上 logical_input/output、semantic_revision、source | — | **不改**（主合同不改） |
| `docs/implementation/r710_implementation_binding.csv` R2-ICD-018 `binding_status` | UNBOUND | BOUND |
| 同上 `implementation_symbol` / `source_path` | UNBOUND / 空 | `Objects::receive` / `kernel/src/arch/aarch64/production/signed_syscalls.rs` |
| 同上 `source_sha256` | 空 | 当前 `cf042de0b9f466cc85e94128ef47a8f01eb7a1d34785496d211f1c0bf959685f`（落账前按最终树重算） |
| 同上 `evidence` | 空 | 三个 `crates/kernel-core/tests/v040_ipc_wait*.rs` + 本文件；并写 `scope: 0x31 flags=2 non-stream single-slot recv ACK only; excludes stream_*/retained_refs; verification NOT_RUN` |
| 同上 `verification_status` | NOT_RUN | **保持** NOT_RUN |
| 同上 `notes` | 初始 UNBOUND | narrow-scope ResultAck（同 WaitEnroll 标准）；trial feature、无 QEMU、非 formal pass |
| `docs/design/v0.4/r7.10/manifest.json` | — | 改 catalog 后更新 interface_catalog.csv 的 sha/bytes（其余不变） |
| `tests/host/test_r710_implementation_binding.py` | bound=1/unbound=88；`catalog_implementation_symbol=1` | bound=2/unbound=87、symbol=2，并为 R2-ICD-018 加与 WaitEnroll 相同的 symbol/path/64hex/evidence 断言 |
| 新 note（建议）`docs/implementation/v040-f04-resultack-binding-20261226.md` | — | scope、file:line、证据、边界、回退方式 |

若采纳：改后必须重跑 `python3 -B tools/verify_r710_implementation_binding.py`、
`python3 -B docs/design/v0.4/r7.10/verify_r710.py`、binding unittest 与 manifest
自检；不产生任何 R7-* 正式 case PASS。

## 验证（本轮，cwd=/Volumes/MacData/CyxiaOS/v0.4.0）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-kernel-core --test v040_ipc_wait --test v040_ipc_wait_bridge --test v040_ipc_wait_wiring --locked --offline` | 0 | 19+12+4 = 35 passed, 0 failed |
| `python3 -B tools/verify_r710_implementation_binding.py` | 0 | STATIC_BINDING_GUARD_PASS；bound=1/unbound=88 |
| `python3 -B docs/design/v0.4/r7.10/verify_r710.py` | 0 | STATIC_DESIGN_SELF_CHECK_PASS |

本轮未改 Rust，未重跑 kernel feature `cargo check`、QEMU 或 EL0。未改
catalog/ledger，所以 `r710_implementation_binding` 计数仍是 bound=1/unbound=88。
相关源码 sha256（建议用的当前值）：signed_syscalls.rs `cf042de0…9685f`；
ipc_wait_bridge_v040.rs `c87c4432f685ca3881ea272f278b3e0b854a2a61fa69ce36c4a3b0b2e687312c`；
ipc_wait_v040.rs `a33af80c931c8bb0c24f8120d2d70284a0d1b2086a8e7d859d7112f52c04661f`。
