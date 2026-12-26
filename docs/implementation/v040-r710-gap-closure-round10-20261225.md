# V0.4.0 / R7.10 缺口补齐 — 第十轮：首个 implementation binding（2026-12-26）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`。
设计仍 Proposed / runtime NOT_RUN；未提升正式门。本轮依据
`r710-owner-decision-packet-20261225.md` 的推荐方案 A（用户连续“补齐缺口”指令下的
工程决断，owner 可回退）执行 **F04.WaitEnroll 窄范围 implementation binding**。

## 变更

- `docs/design/v0.4/r7.10/interface_catalog.csv`（R2-ICD-015 F04.WaitEnroll）：
  `implementation_symbol` UNBOUND → `Objects::receive`；
  `r710_selection_contract.actual_symbol` null → `Objects::receive`；
  `binding` UNBOUND → `BOUND`；`status` → `Proposed / BOUND`。
- `docs/implementation/r710_implementation_binding.csv` 该行：
  `binding_status=BOUND`、`implementation_symbol=Objects::receive`、
  `source_path=kernel/src/arch/aarch64/production/signed_syscalls.rs`、
  `source_sha256=cf042de0...`、`evidence` 指 `v040_ipc_wait_wiring.rs`/
  `v040_ipc_wait_bridge.rs`/`v040-f04-waitenroll-binding-20261225.md`、
  `verification_status=NOT_RUN`（未变）。
- `docs/design/v0.4/r7.10/manifest.json`：更新 interface_catalog.csv 的 sha/bytes；
  其余 34 个 file 的 sha/bytes 核验 0 失配。
- `tests/host/test_r710_implementation_binding.py`：把"全 UNBOUND"的断言改为
  `bound=1/unbound=88`，要求 F04.WaitEnroll 有 symbol/path/64hex sha/evidence，其余 88
  仍严格 UNBOUND；positive_design_claims 仅 `catalog_implementation_symbol=1`。
- 新 `docs/implementation/v040-f04-waitenroll-binding-20261225.md`：绑定 scope、file:line、
  证据、限制、回退方式；`r710-owner-decision-packet` 首部标注已按方案 A 执行。
- 未新增/修改 Rust 代码；无新 syscall/ABI；未改任何验证结果（527 NOT_RUN）。

## 窄 scope（勿过度解读）

仅绑定：`cyxia_startup_catalog` signed 路径的 `Objects::receive` blocking-empty 段
（`v040-ipc-wait-bridge-trial` 默认关闭）→ `enroll_blocking_recv` → `WaitModel::enroll`。
不绑定 CompletionPoll/CancelWait/ResultAck，不含 F02 park/F09 timer，也不代表 QEMU 运行。
无 feature 的默认构建不启用 WaitModel enroll。verification_status 仍 NOT_RUN。

## 验证

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `python3 -B -m unittest tests.host.test_r710_implementation_binding` | 0 | 18 passed |
| `python3 -B tools/verify_r710_implementation_binding.py` | 0 | `bound=1 / unbound=88`；runtime NOT_RUN，formal false |
| `python3 -B docs/design/v0.4/r7.10/verify_r710.py` | 0 | `STATIC_DESIGN_SELF_CHECK_PASS` |
| manifest files sha256/bytes 自检 | 0 | 0 失配 |
| `git cyx-run cargo test --workspace --locked --offline` | 0 | 本轮无 Rust 变更，沿用上一轮全量通过快照 |
| `git cyx-run cargo fmt --all -- --check` | 0 | 通过 |

下一步：等待 owner 对方案 A 是否有效的确认（若否决只需回退这组文件）；考虑下一个最小
BOUND 候选（F04.ResultAck 是否可作为同一 trial 的窄绑定，需单独证据），其余 88 接口仍
UNBOUND；F12/F13/F04 等 trial 及所有未接默认的候选模型仍需生产接线。

后续（2026-12-26 default-enable slice）：`v040-ipc-wait-bridge-trial` 已加入
`kernel/Cargo.toml` 的 default（仅 catalog signed 构建实际编译；owner 可 revert），
见 `v040-f04-wait-default-enable-20261226.md`。

审计跟进（2026-12-26）：`docs/implementation/v040-binding-audit-20261226.md`。
该审计在 `tests/host/test_r710_implementation_binding.py` 新增 1 条选择合同/feature-gate
断言，当前为 19 tests（上表 18 passed 是审计前记录）；未改 design/ledger 数值。

> **时点（00:22:50 后，default-enable slice）：** `kernel/Cargo.toml:19` 的 default 已加入
> `v040-ipc-wait-bridge-trial`（仅在 `cyxia_startup_catalog` signed 构建实际编译）；上文
> “默认关闭”是 00:18 落账时快照。ledger 第 16 行 evidence 已改为 default-enabled；
> 对应文档 `v040-f04-wait-default-enable-20261226.md` 截至 00:26 尚未出现。
