# V0.4.0 F12 父域 CPU 预算：默认签名路径显式接线（2026-12-25）

> **Owner 接受（2026-12-26）**：owner 决策 D3 仅把 `DeploymentSchedulingBudget` 的
> 100 ms window / 10 ms reserve / 90 ms per-CPU ceiling / 70 ms control / 360 ms parent
> 接受为**本分支参考部署候选**（经 checked 构造；不是正式冻结、不是 REF-A53 唯一值）；
> **不关闭 R-02/R-03、不提升门**。见 [owner 决策 D3](v040-owner-decisions-20261226.md)、
> [round16 记录](v040-f12-owner-acceptance-round16-20261226.md)。

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，
HEAD `695dc371e8b98b13ff14e7531ee19feabd9ebafa`。设计仍 Proposed / NOT_RUN。
本切片只把已有父域总额入口接到默认签名 profile 的构造处，不改数值、不改行为，
不声称 F12 唯一账本或父域预算已闭合。

## 改了什么

- `kernel/src/arch/aarch64/production/signed_business.rs:616-635`：`SIGNED_PROFILE`
  不再复制 `SchedulingProfile::REFERENCE`，而是在 const 中用
  `SchedulingProfile::new_with_parent_budget(cyxia_prototype::domains::WINDOW_NS,
  BudgetProfile::new(10_000_000, 70_000_000), 360_000_000)` 构造。五个 const assert
  固定 100 ms 窗口、10 ms IRQ/维护 reserve、90 ms 每核 business 上限、70 ms control
  上限、360 ms 父域总额。`signed_business.rs:636-640` 的 `SCHEDULER` 仍使用该 profile。
- `crates/prototype/tests/f02_parent_budget.rs:91` 新增行为等价测试：上述显式入口
  构造的 profile 必须等于既有 `SchedulingProfile::REFERENCE`，并逐字段等于
  100/10/90/70/360 ms。

## 为何行为不变

- 旧 `REFERENCE`（`profile.rs:130-143`）先用 `new(WINDOW_NS, 10ms/70ms budget)` 得到
  每核 90 ms（pool 暂为 `64 × 90 ms`），再用 `with_pool_budget_ns(360ms)` 收紧。
  新构造直接走 `new_with_parent_budget`：完成同样的窗口/预算校验后把
  `pool_budget_ns` 设为 360 ms。结果所有字段相等，测试已断言。
- 未改 `SchedulingProfile::REFERENCE`、`LEGACY`、`Scheduler::new()`；未删改
  `scheduler.rs:1492-1496` 的每核 90 ms 检查或父域聚合检查；未改任何调用点。
  360 ms / 90 ms 是既有 REF-A53-QEMU-4 候选值，为显式接线原样保留，不是新冻结
  的 F12 数值，也不是 F12 最终权威。
- 其余 REFERENCE 调用点已读：`network_worker.rs:34-36`（仅非 business-package
  路径的独立网络 Scheduler）仍为兼容 REFERENCE；`learning/governance.rs:26-27`
  只用它取窗口/control 常量，不是父域预算入口；其余为测试。以上均未改。

## 验证（cwd = 上面工作树）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-prototype --test f02_parent_budget --locked --offline` | 0 | 5 passed（含新增等价测试） |
| `git cyx-run cargo test -p cyxia-prototype --test f02_pool_budget --test f02_scheduling_profile_validation --test f02_scheduling_profile_behavior --locked --offline` | 0 | 22 passed（6+8+8） |
| `git cyx-run cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --locked --offline` | 0 | Finished；46 warnings（未设 catalog，未编译 `cyxia_business_package`） |
| `git cyx-run env CYXIA_STARTUP_CATALOG_DIR=<历史只读 catalog> CARGO_TARGET_DIR=/Volumes/MacData/CyxiaOS/v0.30.3/tmp/v040-f12-wire-target cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --locked --offline` | 0 | Finished；23 warnings；build 输出含 `cyxia_business_package`，已实际 typecheck 改动块 |

第 4 行 catalog 是历史编译夹具，仅用于打开 `cyxia_business_package` 做类型检查，
不构成当前签名/catalog 有效或运行通过证据。

## 仍缺

- 默认 `Scheduler::new()` / `SchedulingProfile::LEGACY` 仍是历史 64 槽推导；
  `REFERENCE` 仍是兼容候选；`network_worker.rs` 的非 business-package 路径未改。
  360 ms / 90 ms 不是已冻结的 F12 权威。
- `new_with_parent_budget` 现在有 signed 默认路径的 production 构造点，但未接
  `DeploymentProfile`/`Budget` 的真实预算来源，也未接 F12 单一账本、
  `S+U+F=Q`、跨窗债务/UNKNOWN 保管或 `window_ledger`/`resource_bundle_v040`。
- 未运行 QEMU/真实 EL0/native；未新增 syscall 号；未改 `docs/design`；无正式门提升。
