# V0.4.0 F12 WindowAdmission → signed_business 挂接尝试与阻断（2026-12-25）

> **Owner 接受（2026-12-26）**：owner 决策 D3 仅把 `DeploymentSchedulingBudget` 的
> 100 ms window / 10 ms reserve / 90 ms per-CPU ceiling / 70 ms control / 360 ms parent
> 接受为**本分支参考部署候选**（经 checked 构造；不是正式冻结、不是 REF-A53 唯一值）；
> **不关闭 R-02/R-03、不提升门**。见 [owner 决策 D3](v040-owner-decisions-20261226.md)、
> [round16 记录](v040-f12-owner-acceptance-round16-20261226.md)。

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，
HEAD `695dc371`。设计仍 Proposed / NOT_RUN；未改 `docs/design`；未新增 syscall 号；
未 commit；未 revert 已有的 `WindowAdmission` / `new_with_parent_budget` 改动。

## 结论

**没有把 `WindowAdmission` 挂到 `signed_business` 的 `SCHEDULER`，也没有新增
trial feature。** 按 lead 的要求，不挂一个会永久拒绝的 ledger。阻断不是一处缺
口，而是三处同时成立：没有合法的 `C_W^lo`/`C_W^hi` 与 `WindowKey` 来源；
`WindowLedger<1>` 是单窗、无 rollover，而 signed scheduler 是长期运行、每
100 ms 滚窗并重置/续期每线程预算；并且 `WindowLedger` 的状态机无法表达
scheduler 的 `spent` 回退（预留→实际）与 `remove` 释放，现有适配器也只镜像
`admit`。

## 已核对的接入口 / API

- `kernel/src/arch/aarch64/production/signed_business.rs:636`：
  `static mut SCHEDULER = Scheduler::new_with_capacity(SIGNED_PROFILE, …)`；
  `:1634` root 路径走 `scheduler.admit(spec, placement, now_ns())`；
  `:1859` 的 `scheduler_domain::attach` 只在 `v0303-domain-budget-trial` 下挂
  `DomainBudget`，不挂 window。dispatch 在 `:2884/:3407` 起，经
  completion_supply / `dispatch_with_window_headroom`。
- `crates/prototype/src/domains/tasks/scheduler.rs:1338-1342`：全文件只有这一处
  调 `window.admit`（admission）；`dispatch`/`settle_dispatch`/`cancel_unstarted`/
  `remove`/`roll` 没有任何 window 调用（grep `window` 可证）。
- `crates/prototype/src/domains/tasks/scheduler/window_admission.rs:76-81`
  (`WindowAdmission::admit`) 只做窗口内判定 + `WindowLedger::admit`；
  `:116`/`:132` 的构造与 attach 只接受尚未 admit/spend 的 fresh scheduler。
- `WindowLedger`（`crates/kernel-core/src/v0302/budget/window_ledger.rs:342-347`）：
  `windows: [Option<WindowAccount>; WINDOWS]`，一次只有调用方选择的
  `WindowKey` 区间。`admit` 加 `P/U`（:487）；`activate`（:540）；`consume`
  （:580）使 `S` 只增、`U` 减；`complete`（:614）；`cancel` 只退 `P`（:737）；
  `carry_debt`（:770）需要另一个已登记窗口。没有窗口轮转、没有把已 activate
  的 `active_unconsumed` 退回 `F`、也没有把 `S` 调小的转移。
- `SchedulingProfile`（`scheduler/profile.rs:102-106`）只有
  `window_ns/budget/pool_budget_ns`；`parent_budget_ns` 是“一次物理 debit 的
  上限”（`profile.rs:156-167,196-224`），不是服务供给保障下界。
- 设计 `F12_Resource_Ledger.md:260` 要求 `S + U + F_new <= C_W^lo =
  service_supply_guaranteed_lower`，`service_supply_upper` 只诊断；
  `profile_parameters.csv` 的 P-F12-04 supply / window 字段仍 UNBOUND。
  `DomainDeployment` 的 REF-A53 `supply_ns` 明示是 candidate-derived、
  “not a normative guarantee or a measured platform supply”，不能拿来当
  `C_W^lo`；`clock_ref/clock_generation/domain/class/ancestor` 亦无合法来源。

## 为什么不能最小完整同步（blocker）

1. **单窗/无轮转**：`WindowAdmission::admit` 在 `now >= key.end_ns` 时
   `NotReady`。已挂上的 `WindowLedger<1>` 只覆盖一个调用方选定的窗口；signed
   scheduler 长期运行并每 100 ms `roll`，第二窗起所有 admission 都会被永久
   拒绝（若没有其它代码换 ledger）。
2. **`spent` 不可回退**：`settle_dispatch` 把预留的 `reserved_ns` 换成
   `actual_ns`（`scheduler.rs:2009` 起），`actual < reserved` 或
   `cancel_unstarted` 都要减少 scheduler 的 `spent`；`WindowLedger::consume`
   只会让 `S` 增加，没有把 `S` 调小/把 `active_unconsumed` 释放回 `F` 的转移。
   若在 admission 时 `admit(budget)`、之后按 `consume(actual)` 记，则多占的
   `U`/`A` 永远不能释放（并让后续 admission 过度拒绝）；若把预算视为
   `F_new` 的 exact commitment，又和 scheduler 的“预算上限、未花可还”语义不符。
3. **`remove`/跨窗续期**：`remove` 会把线程未用的 per-window budget 从
   scheduler 的 admission 约束里去掉（`scheduler.rs:1392`），但 ledger 里对应
   `U`/`A` 没有可用的释放转移；`roll` 还会重置 `t.spent` 并在下一窗重新给每
   线程 full budget，`WindowLedger` 没有“同一 key 续期”的操作，
   `carry_debt` 只能把未消费额搬到另一个已登记窗口、且不释放旧 `A`。
4. `completion reserve`/control/service/`resize`/RT 等路径也各自动
   `spent`/`control_spent`，当前 window gate 只覆盖普通 `admit`；在未定义
   scope（domain/class/ancestor）与资源维度映射前无法声称同步完整。

## 本轮实际改动

- 仅 `crates/prototype/src/domains/tasks/scheduler/window_admission.rs:19-27`
  的模块文档：写明 **Not attachable to the signed business scheduler yet** 及
  上述单窗/spent 回退/remove/roll 阻断，防止后续误挂。
- 新增本报告。
- 无功能代码改动、无新 feature、无默认路径行为改动、无新 syscall、无设计改门。

## 验证（cwd = 工作树，命令均经 `git cyx-run`）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-prototype --features unified-cpu-pool --test f12_window_admission --locked --offline` | 0 | 7 passed |
| `git cyx-run cargo test -p cyxia-prototype --test f02_parent_budget --locked --offline` | 0 | 5 passed |
| `git cyx-run cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --locked --offline` | 0 | Finished；46 warnings（未设 catalog，未编入 signed_business） |
| `env CYXIA_STARTUP_CATALOG_DIR=…/F02-DIAG-6-20261220/native/periodic-off/fixture/catalog CARGO_TARGET_DIR=…/tmp/v040-f12-wire-target git cyx-run cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --locked --offline` | 0 | Finished；23 warnings；已编入 signed_business |
| `rustfmt --check --edition 2024 crates/prototype/src/domains/tasks/scheduler/window_admission.rs` | 0 | 通过 |

**临时 host probe（已删除，仅为本轮结论取证）**：`WindowLedger<1>` 窗口
1000ns、`C_lo=100`；`admit(task 50)` 后 `S=0,U=50,P=50,A=0`；`dispatch`
reserved=20 并 `complete(actual=10)` 后 ledger 仍是 `S=0,U=50,P=50,A=0`，
而 `cpu_spent_ns(0)=10`；`now=1000` 的下一窗 admission 得到
`Err(NotReady)`。即 admission-only adapter 不镜像 `spent`，且过窗即拒绝。
（该 probe 不在树内。）

## 仍缺（下一轮需要）

- 一个可选方向（未实现）：若 F12 owner 同意把 gate 从 thread admission 改成
  dispatch-time reservation，可在**单窗**里用
  `admit(reserved)` → settle 时 `cancel(reserved-actual)` → `activate(actual)`
  → `consume(actual)` → `complete(actual)` 把 ledger 的 `S+U` 对齐
  `cpus[cpu].spent` 的业务部分（`cancel_unstarted` 退 `cancel(reserved)`）。
  这仍需要真实 supply/key、多窗 rollover 与旧 `S` 保留、overrun 处理以及
  control/completion/resize/RT 的 scope 裁定；未做该改造。
- **F09/F01/F10 的真实供给/窗口来源**：`C_W^lo`/`C_W^hi` 的质量与证明、
  `clock_ref`/`clock_generation`/`window_id`/`start,end`/`domain,class,ancestor`
  的合法来源（P-F12-04 仍 UNBOUND）；不能用 `SchedulingProfile` 的预算上限
  或 REF-A53 candidate `supply_ns` 冒充保障下界。
- **F12 owner 对映射的裁定**：scheduler 的 per-window thread budget 是否算
  `U`；需要哪些 `WindowLedger` 新转移或 reconciliation（预留→实际的多退少
  补、remove 释放 active-unconsumed、跨窗续期/旧 S 保留、carry 语义）。
- 一个真正可用的多窗 ledger（或逐窗重挂 + 真实 supply）+ 在 signed_business
  publication 的 `try_scheduler` 块（与 `scheduler_domain::attach` 同处）挂接的
  默认关闭 trial feature，以及 dispatch/settle/cancel/remove/roll 全路径同步与
  host 测试。
- 未运行 QEMU / EL0 / native；未提升任何正式门。
