# A09 REV-09：ServiceSupply 绑定真实账本 Turn（默认关闭候选）

日期：2026-12-19。工作树
`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-a09-impl-03-role-authority-20261219`，
分支 `work/a09-impl-03-role-authority-20261219`，起点
`fb6e0482db6916b4b799490afd7df9b0ede4b096`（导入 83 项 A09 候选后的状态）。

> 状态：**已修候选 / 默认关闭**。`unified-cpu-pool` 仍不在默认 feature 中，G1-IF-01
> 仍 NOT_READY，设计/manifest/合同未改；未运行 QEMU、实体、native、全 workspace 或
> Chromium；未 commit。host 模型不是 native/正式验收证据。

## REV-09 根因

旧 `settlement::ServiceSupply::new(cpu, class, paid_ns)` 只接收调用方给的
`ServiceClass` 与 `u64`；`recover_admitted` 只检查 `paid_ns == 0`，并用空的
`match Recovery | Completion {}` 放行。`Class`（CPU0 账本）没有 Completion，且
`paid_ns` 不来自账本，因此 1 ns 或任意伪造/错类 supply 都能通过准入。

相关合同依据（设计原文，未修改）：

- `docs/design/v0.30.3/分册/F12_并发机制与分片资源账本.md:327`：原始额度由未下发、
  未消费委托、已消费、唯一托管、已退休/过期等互斥项守恒；供给必须真实记账。
- `docs/design/v0.30.3/分册/F12_并发机制与分片资源账本.md:398`：
  `COMPLETE_RECOVER` 按独立预分配 credit/时间供给处理，不能依赖刚耗尽的普通资源；
  各同质资源保持原守恒式，无第二账本。
- `docs/design/v0.30.3/分册/F02_CPU调度与进程管理.md:809`：必要完成/恢复供给必须
  实际预留，不能拿预算额度数值当作已实现供给。

## 改动

- `kernel/src/arch/aarch64/production/signed_business/settlement.rs`
  - 删除 `ServiceSupply::new(cpu, class, paid_ns)` 与 `paid_ns` 字段。供应只能由
    `ServiceSupply::from_grant(turn: Turn)` 从真实 `Cpu0BudgetLedger::reserve_kernel_with_wall`
    返回的 `Turn` 构造：CPU 取 `cpu::registered_slot()`，class 由
    `turn.accounting_scope()` 的账本 class 派生（只有 `Class::Recovery -> Recovery`），
    并复制 turn 的 `reserved_ns`/`deadline_ns`。role/domain 非内核 Recovery 形状、
    `reserved_ns < 100_000`（`MIN_RECOVERY_RESERVED_NS`，对齐 resident 既有
    `SETTLEMENT_CPU_NS`）、deadline 为 0 的 Turn 都返回 `None`。
  - `ServiceSupply` 携带完整 `Turn`（serial/window/class/actor/role/domain/
    deadline/quota 身份）、CPU 与额度/期限；非 Copy，一次付费尝试消费该 supply。
    `is_current(executing, now)` 每次重新校验 CPU、class、turn 字段一致性、
    最低额度与 `now < deadline_ns`；`recover_admitted` 用它替代原空 match 与
    `paid_ns == 0` 检查，仍保留 `!admitted(executing)` 与 checkpoint。
  - `ServiceClass` 只保留 `Recovery`；CPU0 账本没有 Completion class（F02 的
    paired completion reserve 属于 Scheduler 的另一份物理账本，不是这里的 `Turn`），
    因此 Completion 假配在类型上不可表示，feature 对 Completion 保持 fail-closed。
- `kernel/src/arch/aarch64/production/signed_business.rs`
  - feature-gated 的 `settlement_recovery_admitted` 改为接收完整的
    `Turn`（`cyxia_kernel_core::control_plane::role_budget_v0199::Turn`），
    通过 `ServiceSupply::from_grant(grant)` 构造；构造失败返回
    `Unauthorized`，不扫描/不 claim mailbox。
- `kernel/src/arch/aarch64/production/signed_resident.rs`
  - feature 分支不再把 `grant.reserved_ns()` 作为裸 `paid_ns` 传递，而是把本次
    真实预留的 `grant` 交给 admitted 封装。默认 CPU0-only 分支、CPU0 原
    `settlement_recovery_step`、`reserve_kernel_with_wall(0, ...)` 及其调用顺序未改。
- `tests/host/native_scheduler_settlement_harness.rs.in`
  - 增加 `cyxia_kernel_core::control_plane::role_budget_v0199::{Class, Turn}` 的 host
    模型形状（仅 Turn 身份/class/quota/deadline，不冒充真实账本），原 stub 账本
    返回 `Turn` 而非裸 `Grant`；新增/改写候选用例。
- `tests/host/test_signed_scheduler_settlement.py`
  - 新增 `supply_program()`：使用 `test_signed_recovery_admission.ledger_source()`
    抽取的**真实** `Cpu0BudgetLedger`/`Turn`/`Class` 与本次 supply 定义，验证真实
    100000ns Recovery Turn 产生 supply、1ns 与 Coordination 错类 Turn 被拒。
  - 扩展默认关闭/CPU0 边界源码断言，锁定无 `paid_ns`、无 Completion、无
    `ServiceSupply::new`、构造器仅 `from_grant`、wrapper 接受 `Turn`。

## 测试（均经工作树 `git cyx-run`）

| 命令 | 退出码 | 结果 |
| --- | --- | --- |
| `git cyx-run python3 -B -m unittest tests.host.test_signed_scheduler_settlement -v` | 0 | 6 Python tests OK；默认 26 个 Rust case，feature 36 个，supply real-ledger 1 个；新增负向覆盖 0/1ns、99_999ns、Coordination 错类、role/domain 伪造形状、过期 deadline、外 CPU supply；正例覆盖真实 Turn 字段与同 CPU 准入 |
| `git cyx-run python3 -B -m unittest tests.host.test_a09_impl_10_default_boundary_tripwire tests.host.test_signed_recovery_admission tests.host.test_settlement_wake_handshake tests.host.test_realtime_worker_settlement -v` | 0 | 16 tests OK；默认边界、真实账本准入、wake 与 realtime 结算回归 |
| `git cyx-run cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --features unified-cpu-pool --locked --offline` | 0 | feature 构建通过，31 warnings（与默认相同） |
| `git cyx-run cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --locked --offline` | 0 | 默认构建通过，31 warnings |
| `git diff --check` | 0 | clean |

## 保留缺口 / 未运行

- `Cpu0BudgetLedger` 目前只接受 `CONTROL_CPU == 0`；真实非 CPU0 仍拿不到自己的
  Recovery/Completion grant，`settlement_candidate_admitted` 仍恒 false（资格来源
  未冻结）。本修复不改变该 fail-closed 状态，也不把 host fake ledger 冒充生产账本
  （REV-10 仍由对应 lane 处理）。
- 不做账本 `settle` 的 overrun/期限语义修改；最终付款权威仍是账本与 resident 的
  `budget.settle`。supply 只是把“调用方自报 u64”提升为“账本 Turn + 最低额度/class/
  deadline/CPU 校验”，不新增第二账本，也不声称 Completion 已具备真实供给。
- 未运行：QEMU、实体 A53、native signed resident/signed_business、1/2/4 CPU 运行、
  全 workspace、Chromium、正式 G1/G2/G3/G4/G5 门。
