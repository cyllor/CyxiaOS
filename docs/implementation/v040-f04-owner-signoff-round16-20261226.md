# V0.4.0 / R7.10 F04 owner 裁决落账 — 第16轮（2026-12-26）

- 工作树：`/Volumes/MacData/CyxiaOS/v0.4.0`；分支 `work/v0.4.0-20261225`；
  HEAD `695dc371e8b98b13ff14e7531ee19feabd9ebafa`；沿用已有未提交改动，不 revert / commit。
- 裁决依据：`v040-owner-decisions-20261226.md` **D1/D2**（用户 2026-12-26 07:22 CST
  授权“按你的建议裁决”）。原始问题见 `r710-owner-decision-packet-20261225.md` §5 与
  `v040-f04-poll-cancel-round15-20261226.md` §4；两处正文保留为当时快照。
- 本轮只落文档：本文件、上述两个 packet 顶部 Owner 裁决段及 F04 文档顶部后补指针。
  **未改** `docs/design/**`、`r710_implementation_binding.csv`、其他 ledger、guard、
  测试或 Rust。
- 设计仍 `Proposed`；`runtime_status=NOT_RUN`、`formal_verdict=false`；
  `verification_matrix` 527/527 `NOT_RUN`；ledger 89/89 `verification_status=NOT_RUN`
  （落账时 2 行窄 `BOUND` / 87 `UNBOUND`；其后 F13 lane 并发落账不属本轮）。上述裁决
  不改变这些状态。

## D1 — F04.WaitEnroll / F04.ResultAck 窄 BOUND：owner 回答 Q1–Q5

适用于 R2-ICD-015 `F04.WaitEnroll` 与 R2-ICD-018 `F04.ResultAck` 两行（均已是
`BOUND`、`implementation_symbol=Objects::receive`、verification `NOT_RUN`）；D1 批准
“现有两个 BOUND 行”的窄 scope。

| # | owner 裁决（2026-12-26） |
|---|---|
| Q1 | **接受当前 default-enabled 状态，不 revert**：`v040-ipc-wait-bridge-trial` 保留在 `kernel/Cargo.toml` default，接受 signed `Objects::receive` blocking-empty 路径为 `F04.WaitEnroll` 的唯一 BOUND 入口。这取代原 packet Q1 的“feature 仍默认关”条件；该 feature 只在 `cyxia_startup_catalog` signed 构建实际编译。 |
| Q2 | **`Objects::receive`**（`kernel/src/arch/aarch64/production/signed_syscalls.rs`）；`RecvWaitBridge::enroll_blocking_recv` 是内部 adapter、`WaitModel::enroll` 是候选模型，均不作接口别名。 |
| Q3 | **窄 scope**：WaitEnroll 只覆盖 blocking 空队列 recv 的 enroll 段；ResultAck 只覆盖 0x31 flags=2 非 stream 单槽 recv ACK 段。不宣称完整 F04-D2 / F04，不含 F02 park、F09 timer、F12 completion；排除项照两行 binding 文档（stream_* / retained_refs / ACK-OLD 等），不把窄绑定读成整行语义已实现。 |
| Q4 | **接受 host/feature 证据门槛**：feature 开时经 `Objects::receive` 的真实路径证据 + feature 关原行为回归；不产生 R7 PASS，`verification_status` 仍 `NOT_RUN`、527 行仍 `NOT_RUN`。真实 `Objects::receive` 路径证据仍是欠项。 |
| Q5 | **lead 记录**：F04 owner 在 owner 记录中签 Q1–Q4；按原 packet §7 在最终树现算 sha、同步 selection contract 的 symbol/binding，不改语义合同与 `verification_*`。两行 BOUND 字段此前已落账，本轮只补裁决、不再改字段。 |

注：原 Q3 所列“ACK 重建丢 sticky completion / 重置 wait_ref、wait_generation”已由
`v040-f04-wait-ack-retire-20261225.md` 的 `retire_acked_completion` /
`acknowledge_and_retire` 候选修复，并计入 ResultAck 窄 scope；本裁决仍只在窄 scope 内成立，
不把 host 模型 / cargo check 说成运行证据。

## D2 — F04.CompletionPoll / F04.CancelWait：C4 裁决（Q1–Q4）

R2-ICD-016 `F04.CompletionPoll` 与 R2-ICD-017 `F04.CancelWait` **保持
`Proposed / UNBOUND`**；本轮**无** CompletionPoll/CancelWait 新 ABI。

| # | owner 裁决（2026-12-26） |
|---|---|
| Q1=确认 | 确认第15轮 §2/§2.4：现有 19 个 syscall、现有 flags 与现有 0x50 子协议均不能合法沿用；两行保持 `UNBOUND`。 |
| Q2=暂缓 | 本轮不选 C1/C2/C3：不新增 syscall 号、不改 0x31 flags、不扩 0x50 子协议；不预占空号。 |
| Q3=G1/F04 owner 冻结 | 新合同的 EL0 `wait_ref`、`wait_generation`、poll cursor、`outcome`、CancelWait `reason` 枚举、cap/对象代际授权、max_count/max_ns 上限及满表/分页/EFAULT 语义，由 F04 owner 随 G1 一起冻结。 |
| Q4=是 | F02 ParkCommit/MakeRunnable、F09 TimerArm、F12 completion 的真实 owner 握手与证据，是两行从 `UNBOUND` 改为任何实现状态的前置；之后才再选 C1/C2/C3。 |

## 当前状态与不改项

- `verification_matrix` **527/527 `NOT_RUN`**；ledger 89 行 `verification_status` 全为
  `NOT_RUN`，落账时 **bound=2 / unbound=87**；`runtime_status=NOT_RUN`、
  `formal_verdict=false`、设计 `Proposed`。
- D2 两行仍 `UNBOUND`；没有新增 syscall 号、flag 位、0x50 子协议、ABI 或 Rust 变更。
- 未改 `docs/design/**`、`r710_implementation_binding.csv`、
  `r710_binding_dependencies.json`、guard、测试或 Rust。

## 本轮文档落点

- `r710-owner-decision-packet-20261225.md` 顶部“Owner 裁决（2026-12-26）”段。
- `v040-f04-poll-cancel-round15-20261226.md` 顶部“Owner 裁决（2026-12-26，第16轮）”段。
- F04 文档顶部后补指针：`v040-f04-waitenroll-binding-20261225.md`、
  `v040-f04-resultack-binding-20261226.md`、`v040-f04-waitenroll-evidence-20261226.md`、
  `v040-f04-wait-default-enable-20261226.md`、`v040-f04-wait-wiring-20261225.md`、
  `v040-binding-audit-20261226.md`。
- `v040-current-state-index-20261226.md` 的“顶部 current-state 指针”新增本文件链接。
- 本文件为第16轮 F04 owner 裁决汇总；源头是 `v040-owner-decisions-20261226.md` D1/D2。

## 残余（不因签字关闭）

- 真实 `Objects::receive` 路径证据仍缺：现有 host wire 模型不经过
  `Objects::receive`，source-level guard / cargo check 不是运行证据；没有 feature 开/关
  的真实路径观测，无 QEMU/EL0/native，无 R7 正式 case PASS。
- CompletionPoll / CancelWait 保持 `UNBOUND`；F02 真实 park/notify、F09 timer、F12
  completion 握手与 G1 登记未完成；F04 全接口未完成。
- 原 `v040-binding-audit-20261226.md` 的治理缺口：owner Q1–Q4 签字现由 D1 补记；
  真实路径补证仍缺。
- 建议 lead 另加（本轮**未执行**）：把本文件路径加入 `r710_implementation_binding.csv`
  的 R2-ICD-015 / R2-ICD-018 `evidence`（可选在 notes 指向第16轮裁决），**不改**
  `implementation_symbol` / `source_path` / `source_sha256` / binding 计数 /
  `verification_status`。该 CSV 可能正被 F13 binding lane 读写，本轮未碰；加后重跑
  guard 并确认证据路径存在、counts 不变。
- `v040-r710-review-closure-matrix-20261226.md` 的 R-01 仍写“owner Q1–Q4 签字、真实
  Objects::receive 路径证据”，本轮未改；建议 lead 在第16轮汇总改为“签字已补，真实
  路径证据仍缺”。

## 验证（cwd=/Volumes/MacData/CyxiaOS/v0.4.0）

| 命令 | exit | 结果 |
|---|---:|---|
| `python3 -B tools/verify_r710_implementation_binding.py`（本轮开始基线） | 0 | `STATIC_BINDING_GUARD_PASS`；interfaces=89 ledger=89 bound=2 unbound=87 dependency_entries=12 work_packages=60 verification_rows=527；runtime=NOT_RUN formal_verdict=false |
| 同上（文档落账后，F13 lane 完成） | 0 | 07:28:00 `STATIC_BINDING_GUARD_PASS`；interfaces=89 ledger=89 bound=3 unbound=86 dependency_entries=21 work_packages=60 verification_rows=527；runtime=NOT_RUN formal_verdict=false（F13 lane 并发新增 1 行 F13 窄 BOUND，非本轮） |
| `git diff --check` | 0 | 无输出（本轮改动文件为未跟踪文档；另查 10 个文件行尾空白/冲突标记 0） |
| 读回 | — | 两个 packet 顶部、F04 两行 BOUND 字段、89/527 计数已逐项读回 |

- 07:24 基线：`STATIC_BINDING_GUARD_PASS`、`interfaces=89 ledger=89 bound=2
  unbound=87 dependency_entries=12 work_packages=60 verification_rows=527`、
  runtime=NOT_RUN、formal_verdict=false。
- 文档落账后 F13 binding lane 并发落账期间复跑曾 exit 1（中间态：dependency manifest
  的 `kernel/Cargo.toml` / `crates/kernel-core/src/security/mod.rs` sha 不匹配、F13
  case/catalog/ledger 短暂不一致、F13 evidence 文档暂缺）。该 lane 完成后 07:28:00
  复跑 exit 0，counts 变为 bound=3/unbound=86、dependency_entries=21（F13 新增一行窄
  BOUND，非本轮）；verification 仍 527 `NOT_RUN`、runtime `NOT_RUN`、formal false。
  本轮未改这些并发文件。

未运行：QEMU / EL0 / AArch64 native、cargo、其他正式 gate。
