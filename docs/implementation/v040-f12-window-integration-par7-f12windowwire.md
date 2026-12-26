# V0.4.0 F12 窗口下界接入：可选 Scheduler 准入适配（2026-12-25）

> **Owner 接受（2026-12-26）**：owner 决策 D3 仅把 `DeploymentSchedulingBudget` 的
> 100 ms window / 10 ms reserve / 90 ms per-CPU ceiling / 70 ms control / 360 ms parent
> 接受为**本分支参考部署候选**（经 checked 构造；不是正式冻结、不是 REF-A53 唯一值）；
> **不关闭 R-02/R-03、不提升门**。见 [owner 决策 D3](v040-owner-decisions-20261226.md)、
> [round16 记录](v040-f12-owner-acceptance-round16-20261226.md)。

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，
HEAD `695dc371`。设计 `docs/design/v0.4/r7.10` 仍 Proposed / NOT_RUN；未改
`docs/design`；未新增 syscall 号；未提升任何正式门。

## 结论

本轮把 F12 `WindowLedger` 的 `S + U + F_new <= C_W^lo` 作为**显式、可选、默认
不挂接**的第二道准入条件接进 `Scheduler::admit`（以及同路径的
`prepare_admission`）。它只在 `unified-cpu-pool` feature 下编译（该 feature
本来就依赖 `cyxia-kernel-core`）。默认 `new/new_with_profile/new_with_capacity`
的字段是 `None`；`signed_business` 的 `SCHEDULER` 仍是 `new_with_capacity`，
所以默认/signed 路径行为不变。

没有真实供给数据，所以**没有任何默认或 signed 调用点 attach 窗口**，也没有
在实现里写死 `C_W^lo`、`WindowKey` 或 `DeploymentProfile` 数值；测试里的 6/10/8
等全部是 `WindowLedger` 模型已有的合成算术向量。

## 改动

- `crates/kernel-core/src/v0302/budget/window_ledger.rs:342`：`WindowLedger` 增加
  `#[derive(Clone)]`（`Scheduler::accounting_snapshot` 需要克隆可选 gate）。
  顶注释从“无 scheduler 调用”改为“仅显式 opt-in prototype adapter 调用，
  默认/signed/syscall 路径不调用”。
- 新 `crates/prototype/src/domains/tasks/scheduler/window_admission.rs`：
  - `WindowAdmission` (:30) 持调用方已 `register_window` 的 `WindowLedger<1>`
    与精确的 `WindowKey`；`new` (:37) 先 `key.validate()`（缺 clock generation
    拒绝），再要求该 key 的 account 已登记，否则 `NotReady`/`Range`。
  - `admit(now, new)` (:66) 先要求 `now` 落在 `[start_ns, end_ns)`；随后真的
    调用 `WindowLedger::admit` (:70)，由它检查 quality、`S+U+F_new<=C_W^lo` 和
    `R_close` 容量。`LowerBound/Capacity/Overflow` → `Error::Budget`，
    `UnknownQuality/MissingClockGeneration/UnknownWindow` → `Error::NotReady`
    (:74-97)。`diagnostic_upper` 不参与任何调度准入判断。
  - `Scheduler::new_with_window_ledger(profile, key, ledger)` (:106) 与
    `attach_window_ledger` (:122) 只接受尚未 admit/spend 的 fresh scheduler
    （`occupied==0 && ledger_cpus==0 && sequence==0`，否则 `Busy`）；第二次挂接
    返回 `Conflict`；有只读 `window_admission()` / `window_ledger()`。
- `crates/prototype/src/domains/tasks/scheduler.rs:489`：
  `#[cfg(feature = "unified-cpu-pool")] window_admission: Option<WindowAdmission>`。
  `:1333-1342` 在**所有旧的 profile/pool 检查**通过且已确认有空线程槽后调用
  `window.admit(now, spec.budget_ns)`；失败返回 `Admission::Deferred(error)`，
  因而 `admit()` 得 `Err`，`prepare_admission()` 保持既有 `Ok(None)` 语义。
  只有拿到 gate 的成功才继续写线程表（失败不产生线程、不扣旧池）。
  `:144` 只给 feature 构建的 `SCHEDULER_METADATA_LIMIT_BYTES` 加上
  `size_of::<Option<WindowAdmission>>()`；默认（无 feature）的常量与布局不变。
  `:582` 的 `accounting_snapshot` 克隆 gate 字段，snapshot 不调用 admit。
- 新 `crates/prototype/tests/f12_window_admission.rs`（7 个测试，整文件
  `#![cfg(feature = "unified-cpu-pool")]`，全部合成算术向量）：
  - 设计原文向量 `C_lo=6, C_hi=10, F_new=8` → 调度准入 `Budget` 拒绝；随后 6
    刚好通过，再 1 拒绝。
  - 预置 `U=5, C_lo=10, C_hi=20`：8 / 10 / 6 三个需求都被 lower bound 拒绝
    （池与池上限都还够，20 上界被忽略），再 5 通过使 `U=10`，再 1 拒绝；
    `prepare_admission` 走同一 gate。
  - `SupplyQuality::Unknown` → `NotReady`，线程数、S/U/P/admitted_new 均不变。
  - 默认 `Scheduler::new()` 无 gate、profile 仍 `LEGACY`、旧 90ms 准入仍通过；
    同一 8/10/6 在无 gate 的 profiled scheduler 上正常通过（None → 旧行为）。
  - 非 fresh 挂接 `Busy`、二次挂接 `Conflict`、缺 clock generation / 未登记 key
    `NotReady`、`now` 在窗口外 `NotReady` 且不增账。
- `docs/design` 未改；没有新 syscall；没有改 `SchedulingProfile::LEGACY/REFERENCE`
  或 signed profile 数值。

## 为什么还没接 `signed_business` / `scheduler_domain`

- `kernel/src/arch/aarch64/production/signed_business.rs:636` 的
  `static mut SCHEDULER = Scheduler::new_with_capacity(SIGNED_PROFILE, ...)` 不
  传 window，所以 `window_admission == None`；`:1634` 的 root
  `scheduler.admit(spec, placement, now_ns())` 走同一个 `Scheduler::admit`，但
  gate 为 None，**行为原样**。`:1859` 的 `scheduler_domain::attach` 只挂
  `DomainBudget`。
- `kernel/src/arch/aarch64/production/signed_business/scheduler_domain.rs:34`
  的 `attach` / `stage_start` 没有 F09 时钟或真实供给 owner 提供的
  `window_id/clock_ref/clock_generation/start/end/domain/class/ancestor` 与
  `C_W^lo/C_W^hi` 质量；`Scheduler::admit` 只有 `now`，无法从 `now` 推出这些字段。
  没有数据可传，所以**不 attach**，不编造 `C_W^lo`。
- 默认 360 ms `parent_budget_ns` 是池/父域上限，不是窗口保障下界 `C_W^lo`；
  本轮没有把它或任何旧常量当 `C_W^lo`。

## 仍缺 / 阻断点（不能据此称 F12 已闭合）

- 真实 `C_W^lo/C_W^hi` 与 WindowKey 的来源（F09 实际时间、F01/F08/F10 供给
  owner、误差/竞争/故障包络、独立供给证明）仍 UNBOUND；P-F12-04 未解。
- 该 adapter 只镜像 *admission*：`dispatch` 不调用 `WindowLedger::activate/consume`，
  `complete`/`remove` 不 `complete`/`cancel`，跨窗 `carry_debt`/窗口 rollover 未接。
  因此已 attach 的 ledger 中 `S` 不会增长、`U` 只随每次 admission 增长、不会
  在任务退出时释放 —— 方向保守（会过度拒绝），**不能直接用于长期运行的真实挂接**。
  尚未证明一个 window ledger 与 Scheduler 现有 `spent/actual/reserved` 的逐事件
  S/U 守恒（也未声称做到 F12 唯一账本）。
- `scheduler_domain`/signed_business 默认路径仍未 attach（上面已说明原因）。
  RT 的 `admit_realtime_inner`（`crates/prototype/src/domains/tasks/scheduler/realtime.rs:349`）
  是独立合同路径，本轮不受该 gate 影响，符合 F12 “RT 独立供给与需求”的边界。
- 未运行 QEMU / 真实 EL0 / native；默认 `cargo check` 只证明 host / AArch64
  类型检查，不是运行证据。

## 验证（cwd = 工作树；均经 `git cyx-run`）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-prototype --features unified-cpu-pool --test f12_window_admission --locked --offline` | 0 | 7 passed |
| `git cyx-run cargo test -p cyxia-prototype --test f02_parent_budget --locked --offline` | 0 | 5 passed |
| `git cyx-run cargo test -p cyxia-prototype --test f02_pool_budget --test f02_scheduling_profile_validation --test f02_scheduling_profile_behavior --locked --offline` | 0 | 6 + 8 + 8 = 22 passed |
| `git cyx-run cargo test -p cyxia-kernel-core --test window_ledger --locked --offline` | 0 | 9 passed |
| `git cyx-run cargo test -p cyxia-prototype --features unified-cpu-pool --locked --offline` | 0 | 全量通过（合计 1137 passed / 0 failed，含 doc-tests） |
| `git cyx-run cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --locked --offline` | 0 | 通过；46 warnings |
| `git cyx-run cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --features v0303-domain-budget-trial --locked --offline` | 0 | 通过；46 warnings |
| `rustfmt --check --edition 2024 <本轮 4 个文件>` | 0 | 通过 |

（`cargo fmt --all -- --check` 在本轮前已有其它并行改动的既存格式差异，不能作为
本轮结论；只对上述本轮文件做 rustfmt 检查。）
