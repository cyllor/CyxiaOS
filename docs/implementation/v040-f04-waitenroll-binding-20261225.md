# R7.10 F04.WaitEnroll — 窄范围 implementation binding（2026-12-26）

> **第16轮 owner 裁决后补（2026-12-26）：** owner 已在
> `v040-owner-decisions-20261226.md` D1 中回答 Q1–Q5（Q1 接受当前 default-enabled 状态、
> 不 revert；Q2=`Objects::receive`；Q3=窄 scope；Q4=host/feature 证据门槛；Q5=lead 记录）。
> 该签字**不改变** `verification_status=NOT_RUN` / 527 行 `NOT_RUN`，也不补足真实
> `Objects::receive` 路径证据（仍欠）；下方正文保留当时快照。汇总见
> `v040-f04-owner-signoff-round16-20261226.md`。

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`。
这是首个从候选模型晋升为 `implementation_symbol` 的接口，**scope 明确为窄范围、trial
feature 内、无 QEMU/native 运行证据、verification 仍 NOT_RUN**。设计仍 Proposed，门未提升。

## 决策

- 依据用户连续指令“补齐缺口”与 `r710-owner-decision-packet-20261225.md` 的方案 A 推荐：
  2026-12-25 接受 `v040-ipc-wait-bridge-trial` signed `Objects::receive` blocking-empty 路径
  作为 `F04.WaitEnroll` 的唯一 BOUND 入口。**2026-12-26 的默认启用 slice 已把该 trial
  feature 加入 `kernel/Cargo.toml` 的 default（owner 可 revert；仅在 catalog signed 构建
  实际编译）**，详见 `v040-f04-wait-default-enable-20261226.md`。此为工程决策推定，owner 可变更。
- 只绑定“blocking receive 空队列 → `RecvWaitBridge::enroll_blocking_recv` →
  `WaitModel::enroll`”这一段；不连带绑定 CompletionPoll/CancelWait/ResultAck，也不声明
  full F04-D2 等待语义 / F02 park / F09 timer。
- `verification_status` 保持 `NOT_RUN`；不产生任何 R7-* 正式 case PASS。

## 设计与实现位置

- 合同：`docs/design/v0.4/r7.10/interface_catalog.csv` R2-ICD-015
  `F04.WaitEnroll`，`implementation_symbol` 由 UNBOUND → `Objects::receive`，
  `r710_selection_contract.actual_symbol="Objects::receive"`、`binding="BOUND"`，
  `status="Proposed / BOUND"`。
- 代码：`kernel/src/arch/aarch64/production/signed_syscalls.rs:313` `Objects::receive`
  → `:375` `enroll_blocking_recv(generation, seq, args[3], now)`；
  `crates/kernel-core/src/security/ipc_wait_bridge_v040.rs:170`、
  `crates/kernel-core/src/security/ipc_wait_v040.rs:357` WaitModel::enroll；
  功能由 `kernel/Cargo.toml:335` `v040-ipc-wait-bridge-trial`（自 2026-12-26 起在 default；
  仅 catalog signed 构建实际编译）控制。
- 源文件 sha256：`cf042de0b9f466cc85e94128ef47a8f01eb7a1d34785496d211f1c0bf959685f`
  （`kernel/src/arch/aarch64/production/signed_syscalls.rs`）。

## 证据与验证

- `crates/kernel-core/tests/v040_ipc_wait_wiring.rs`（4，`#[test]` 数）：host wire
  协议模型；文件头明言“不编译/不运行 kernel 接线”，不经过 `Objects::receive`。
- `crates/kernel-core/tests/v040_ipc_wait_bridge.rs`（12）、`v040_ipc_wait.rs`（19）、
  `v040_ipc_blocking.rs`（5）：等待/完成/超时/ACK/退休模型。
- `cargo check ... --features v040-ipc-wait-bridge-trial`（catalog signed）：exit 0，证明
  编译代入；未运行 EL0/QEMU。2026-12-26 起用 default features 的 catalog signed check
  同样 exit 0，kernel artifact 的 features 含 `v040-ipc-wait-bridge-trial`。
- `python3 -B tools/verify_r710_implementation_binding.py` → 0（bound=1/unbound=88）
  —— 仅 static symbol/sha/evidence guard（非正式 verdict）。
- 审计（2026-12-26，`docs/implementation/v040-binding-audit-20261226.md`）：静态一致，
  但 owner packet §7 的“owner Q1–Q4 签字 + feature 开/关真实 `Objects::receive` 路径
  证据”前置未满足：本轮未新增该路径证据（只有 host 模型与 cargo check），也没有
  owner 签字记录。该 BOUND 属工程决策推定，只能读作 trial feature 内的窄静态锚点。

## 已知边界（不可读出范围）

- 2026-12-26 起 `v040-ipc-wait-bridge-trial` 已在 default features 中。它只在
  `cyxia_startup_catalog` signed 构建实际编译；无 `CYXIA_STARTUP_CATALOG_DIR` 的普通
  default 构建仍选 `production/resident.rs`，不编译 `signed_syscalls.rs`。blocking 仍走
  旧 `BLOCKED`→PC 回退重试，feature 只是额外 WaitModel enroll；owner 可移除该 default 项 revert。
- 无 用户态 WaitEnroll syscall/ABI 注册；无 F02 park token / 通知 latch；无 F09 timer /
  cancellation / CompletionPoll / ResultAck 接线；无 QEMU/native/EL0 证据。
- guard 只证明 symbol 字面存在于文件与 sha 匹配，不证明语义；本窄绑定不等同 F04 全接口。
- 若 owner 不接受，仅需 revert 本次 catalog/ledger/manifest/test 变更，候选模型仍在。
