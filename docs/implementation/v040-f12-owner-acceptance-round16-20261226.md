# V0.4.0 F12 D3 Owner 接受记录 — signed 参考部署候选（第 16 轮，2026-12-26）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，
HEAD `695dc371e8b98b13ff14e7531ee19feabd9ebafa`。保留既有未提交改动，未
revert、未 commit；未改 `docs/design/**`、ledger/guard 或其它 lane。
设计仍 **Proposed / runtime NOT_RUN / formal_verdict=false**。

## Owner 决定（D3）

依据 [v040-owner-decisions-20261226.md](v040-owner-decisions-20261226.md):19-23 的 D3：
owner 接受当前经 checked 构造的 `DeploymentSchedulingBudget` —— **100 ms window /
10 ms reserve / 90 ms per-CPU ceiling / 70 ms control / 360 ms parent** —— 作为
**本分支参考部署候选**。

边界（不得扩大）：

- 只是**候选接受**：**不是正式冻结**，也不是 **REF-A53 唯一值**；
- **不关闭 R-02 / R-03**：F12 单一多维账本、`C_W^lo`/`WindowKey` 来源与 window gate
  接入仍未闭合；R-02/R-03 维持 `PARTIAL_OWNER_BLOCKED`；
- **不提升任何门**：设计仍 Proposed / NOT_RUN，无 formal PASS；
- 不改数值、不改行为，未改 ledger/design/guard。

## 改动

- 新文件：本记录。
- 当前文档后补指针（只加说明，不改原文/既有结论）：
  `v040-f12-budget-round13-20261226.md`、`v040-f12-window-lifecycle-20261226.md`、
  `v040-f12-shared-accounting-round15-20261226.md`、`v040-f12-default-wiring-20261225.md`、
  `v040-f12-signed-window-ledger-trial-20261225.md`、
  `v040-f12-window-integration-par7-f12windowwire.md`、`v040-closure-audit-02-03-20261226.md`
  均在第 3 行起；`v040-current-state-index-20261226.md:42-44`；
  `v040-r710-review-closure-matrix-20261226.md:7-11`。统一写明“Owner 接受
  （2026-12-26）”= 仅参考部署候选接受，**不关闭 R-02/R-03、不提升门**。
- `kernel/src/arch/aarch64/production/signed_business.rs:645-647`：在既有候选注释后加
  D3 说明，把 `SIGNED_DEPLOYMENT_BUDGET` 标为 owner-approved reference deployment
  candidate only（非正式冻结、非唯一值、不关闭 R-02/R-03）。数值与行为未变：
  `SIGNED_DEPLOYMENT_BUDGET` 仍由 `DeploymentSchedulingBudget::new` 构造（`:649-662`），
  `SIGNED_PROFILE` 仍由 `.scheduling_profile()` 派生（`:663-667`），既有 7 个 const
  assert 原样（`:668-674`）。
- `crates/prototype/tests/f12_deployment_budget.rs:7-11` 模块文档与 `:19` 的
  `signed_candidate` 注释加 D3 指针；测试逻辑与数值未改。

## “由 DeploymentSchedulingBudget 派生”的断言

- 生产侧（编译期）：`SIGNED_PROFILE` 的类型注解是 `SchedulingProfile`，值来自
  `SIGNED_DEPLOYMENT_BUDGET.scheduling_profile()`；同一 `DeploymentSchedulingBudget::new(...)`
  在 const 上下文被 checked，`SIGNED_PROFILE` 的 window/reserve/business/control/parent
  与 `SIGNED_DEPLOYMENT_BUDGET` 的 cpu_count/parallel_permits 由 const assert 固定
  （`signed_business.rs:668-674`）。不是另一份独立数值常量。
- host 侧：`crates/prototype/tests/f12_deployment_budget.rs:24-54` 用
  `DeploymentSchedulingBudget::new(100*MS, 90*MS, 10*MS, 70*MS, 360*MS, 4, 4)` 构造，
  逐字段断言 100/90/10/70/360 ms 与 4 CPU/4 permits，并断言派生 profile ==
  `SchedulingProfile::REFERENCE`。本轮复跑通过；该断言已存在，未另加重复测试。

## 验证（cwd = 工作树）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-prototype --test f12_deployment_budget --locked --offline` | 0 | 5 passed |
| `git cyx-run cargo test -p cyxia-prototype --features unified-cpu-pool --test f12_deployment_budget --locked --offline` | 0 | 6 passed |
| `git cyx-run cargo test -p cyxia-prototype --test f02_scheduling_profile_validation --test f02_scheduling_profile_behavior --test f02_parent_budget --test f02_pool_budget --locked --offline` | 0 | 8+8+5+6 = 27 passed |
| `rustfmt --edition 2024 --check --config skip_children=true kernel/src/arch/aarch64/production/signed_business.rs` | 0 | 通过 |
| `rustfmt --edition 2024 --check --config skip_children=true crates/prototype/tests/f12_deployment_budget.rs` | 0 | 通过 |
| `git diff --check` | 0 | 通过 |

（`rustfmt --check signed_business.rs` 会下钻既有 child modules，那里有其它并行改动的
既存格式差异；本轮用 `skip_children=true` 只检查本轮触及文件，未格式化其它 lane。）

## 仍缺（未因 D3 改变）

- R-02：仍无正式冻结的 `DeploymentProfile`/Budget、父域 grant 账，默认 window=None；
  signed 的 domain budget 与 REF-A53 70/17.5 仍是两套候选；90/360 不是正式权威。
- R-03：仍无 F12 单一多维账本；`C_W^lo`/`WindowKey` 来源 UNBOUND；`WindowLedger`/
  `WindowAdmission` 仍是 optional 候选，未接入 `signed_business` 默认路径。
- 没有 QEMU/EL0/native 执行证据；未提升任何 formal gate。
