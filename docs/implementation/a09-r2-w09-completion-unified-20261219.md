# A09 第二轮 W09：completion-supply × unified-cpu-pool 候选适配（默认关闭）

日期：2026-12-19。工作树
`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-a09-r2-w09-completion-supply-20261219`，
分支 `work/a09-r2-w09-completion-supply-20261219`，起点
`fb6e0482db6916b4b799490afd7df9b0ede4b096`。本轮开始时没有现成的 W09 工作树；
从上述起点新建后，机械导入了 `work-a09-int-20261219` 的 51 项默认关闭候选
改动（跟踪文件 patch + 未跟踪文件逐字复制，未修改该工作树）。

> 状态：**partial——最小候选适配切片**，不是 CPU0 原生业务交付。G1-IF-01 仍
> `NOT_READY`，设计/合同/G1 状态未改，未 commit。host 模型与 check 不是
> QEMU/实体/native 证据。

## 合同映射

- F02:775「每个任务实际 CPU 区间唯一归账」与「墙钟期限与 CPU 消耗分开」。
- F02:801 必要完成/恢复 worker 使用统一 CPU 资格（包含合格 CPU0），独立时间
  保留/上限/周期相位/截止/并行度及父级供给准入。
- F02:809「工作数量、队列槽、续执行对象、最大并行度与必要完成供给必须同时
  准入」；取消/卸载不消耗独立完成保留；超时不是停止证明。
- 01:31 `A = online ∩ healthy ∩ admitted`；可运行集合再交 affinity、ISA 能力、
  分区。
- 未找到可直接引用的正式 03 验收 ID；本轮不宣称任何正式验收项关闭。

## 本轮新增（只涉及默认关闭候选）

### 1. 模型适配层：资格观察约束 CompletionSupply

新文件
`crates/prototype/src/domains/tasks/scheduler/unified_completion_supply.rs`，
仅在 prototype 的非默认 `unified-cpu-pool` feature 下编译（该 feature 新增
可选的 `cyxia-kernel-core` 依赖，并启用其 `unified-cpu-pool` 模型）。

- 新配对派发只接收 crate-private 构造的 `ProtectedCompletionAdmission`：
  它同时携带资格观察和受保护拓扑的 `slot <-> CpuId <-> cpu_generation`
  绑定表。公开的 `EligibilityObservation` 只留在 host/model 侧，不能传给
  `reserve`；公开的 `UnifiedCompletionBinding` 只是惰性数据。
- `UnifiedCompletionSupply::reserve(...)` 以调用者明确给出的
  `current_profile_generation`（不从 observation 自身回填）和
  `ObservationEpochs` 对**精确 CPU 实例**调用真实的
  `EligibilityObservation::authorize`；slot 与 CPU generation 只从受保护
  绑定表解析，缺失、重复或 generation 不匹配都在扣账前拒绝。
  `Err(Eligibility(_))` / `Err(Placement(_))` 时尚未触碰 Scheduler。通过后
  才调用真实 `CompletionSupply::reserve`（最终是
  `Scheduler::dispatch_with_completion_reserve`），保持一个 Scheduler 物理
  账本、无第二配额、不内建 89 ms / 1 ms 常量；全部 `maximum_ns`、
  `headroom_ns`、`completion_ns` 由调用者提供。
- 包装类型只转发既有 `CompletionSupply` / `Scheduler` 序列：
  `confirm_stop`（exact `Dispatch` + 受信 `ExecutionStop::Returned/NotEntered`
  回调）、`begin_completion`、`settle`（先业务回执、后独立完成回执）。
  `begin_completion` / `settle` 固定使用绑定的 slot，不接受另一执行 CPU。
- 资格只作为**新**配对派发的准入门；已受理的配对义务（业务停止证明和已预付
  完成区间）不因之后的观察变化被撤销。新的派发须重新 authorize。

### 2. 原生候选的 fail-closed 互锁

`kernel/src/arch/aarch64/production/signed_business/completion_supply.rs` 在
`#[cfg(feature = "unified-cpu-pool")]` 把
`unified_qualification_allows` 固定为 `false`：native worker 目前没有 A09-02
列出的受保护资格观察来源，因此当两个开关同时打开时旧的无资格配对路径不得
运行，`dispatch` 走原样的 `dispatch_with_window_headroom` fallback（无配对
预留、无额外扣账、仍可 `cancel_unstarted`）。此时 admission 也不再把 1 ms
completion reserve 从 root promise 中扣掉：`admission_budget_ns` 保持完整
90 ms，避免“无 completion reserve 却少 1 ms”的静默缩水。feature 关闭时该
函数恒为 `true`，原有 `CYXIA_COMPLETION_SUPPLY` 候选逐字保持。
`kernel/Cargo.toml` 的 `unified-cpu-pool` feature 同时启用
`cyxia-kernel-core/unified-cpu-pool` 以暴露资格模型；`kernel` 默认 feature 集
未改。

### 4. 2026-12-19 审核修复（REV-16/17/18/19/23）

- REV-16：`signed_business.rs` 的 admission 预算扣减改由
  `completion_supply::admission_budget_ns` 计算；双 feature 时
  `admission_reserve_ns() == 0`，fallback 保留完整 90 ms。
- REV-17/19：`reserve` 改收 crate-private `ProtectedCompletionAdmission`
  （内含保护性绑定表），不再接收公开 `EligibilityObservation`；slot 由
  `CpuId` 在该 token 内解析，缺失/重复/generation 不符在扣账前拒绝。
- REV-18：`reserve` 增加显式 `current_profile_generation` 入参并从 observation
  自填逻辑删除；旧 observation 的 gen 9 对 current gen 10 返回
  `StaleProfileGeneration`。
- REV-23：native harness 第二次 window dispatch 前显式 `paired = None`，
  并断言新 reservation 与上一窗口不同、`cpu_spent_ns` 只记新窗口的
  `NATIVE + RESERVE`。
- 新增正/负向 Rust 单测位于
  `crates/prototype/src/domains/tasks/scheduler/unified_completion_supply/tests.rs`
  （10 项）；`crates/prototype/tests/unified_completion_supply.rs` 保留公开
  API 形状契约测试（2 项）。

### 3. 未改

- 默认 feature、`BUSINESS_MASK`、CPU0 拒绝点、`Cpu0BudgetLedger`、
  `settlement*`、`CYXIA_COMPLETION_SUPPLY` 默认值、旧 89 ms/1 ms 候选 profile、
  `docs/design`、`contracts/g1`。
- 没有改 `signed_business.rs` 调用点，没有新装 native 后门。

## 验证（均经 `git cyx-run`，工作目录为本工作树）

| 命令 | 退出码 | 结果 |
| --- | --- | --- |
| `cargo test -p cyxia-prototype --features unified-cpu-pool --test unified_completion_supply --locked --offline` | 0 | 6 tests OK：CPU0 合格→配对预付/停止/分账；不合格→scheduler 未扣账+原 legacy 路径仍在；稀疏 CPU 40；陈旧/未知/亲和/分区/ISA 拒绝；已受理配对不因后续观察变化而撤销；NotEntered 零业务+付费完成 |
| `python3 -B -m unittest tests.host.test_a09_r2_w09_completion_unified -v` | 0 | 2 tests OK；feature-on native 真实 `completion_supply.rs`+Scheduler harness 5 passed，验证回退无 completion debt/额外扣账；静态检查默认关闭与接线 |
| `env -u CYXIA_COMPLETION_SUPPLY CYXIA_STARTUP_CATALOG_DIR=.../tmp/l09-catalog cargo check --locked --offline -p cyxia-kernel --target aarch64-unknown-none-softfloat` | 0 | 默认 kernel 构建通过 |
| 同上，`--features unified-cpu-pool`、不设 `CYXIA_COMPLETION_SUPPLY` | 0 | feature 构建通过（16 warnings，基线 12） |
| 同上，`--features unified-cpu-pool` 且 `CYXIA_COMPLETION_SUPPLY=1` | 0 | 两个开关同开编译通过；native 候选只能回退原路径（由 host harness 证明） |
| `python3 -B -m unittest tests.host.test_f02_completion_supply_native -v` | 0 | 2 Python tests OK，默认 10 Rust harness passed（旧开关关闭路径未回退） |
| `python3 -B -m unittest tests.host.test_a09_impl_10_default_boundary_tripwire -v` | 0 | 6 tests OK；默认边界/G1 NOT_READY/默认 feature 未改 |
| `cargo test -p cyxia-prototype --test completion_supply_wiring --locked --offline`（默认 feature） | 0 | 7 tests OK |
| `git diff --check` | 0 | clean |
| `rustfmt --edition 2024 --check`（仅本轮新增 2 个 Rust 文件） | 0 | 通过；既有 `scheduler.rs`/`completion_supply.rs` 有 fb6e 基线格式差异，未顺手格式化 |

## 剩余缺口（不能当作已接线完成）

1. **native 资格来源仍无**：A09-02 的 `ObservationGap` 六项仍 OPEN（无受保护
   CPU inventory、权威 online/health/admission 观察、冻结 ISA 目录、一致
   epoch、placement policy 来源、A09-01 谓词）。因此 native 互锁恒为 false，
   CPU0/非 CPU0 的 native 配对完成供给都不能启用。需要 G1-IF-01 冻结和保护
   适配层同批接线，不能用 `CpuLayout`/mask 冒充。
2. **CPU0 原生业务槽、worker、权限、唤醒仍缺**：Scheduler 模型与 host 测试已能
   让 CPU0/稀疏 CPU 走同一路径，但 native `BUSINESS_CORES=3` 数组、GATES、
   TID 槽、`signed_resident::run` 断言、单 CPU0 前台、role manifest/cap/syscall
   授权和 `WAKE_TARGETS`/SGI 路由未改（I05/I08 的 partial 仍在）。
3. **未接入 W07 `DomainBudget` 父账本**：本轮不新增第二账本，业务与完成仍共用
   Scheduler 的同一物理账本；`DomainBudget` 没有 completion-reserve 原语，
   `Cpu0BudgetLedger` → `DomainBudget` 的交接也未与本适配器合并。真正的
   「唯一 parent 域账本 + per-CPU supply」完成供给账仍 OPEN。
4. **未接原生调用者**：`signed_business.rs` 的 worker 仍没有受保护的
   `EligibilityObservation`；`UnifiedCompletionSupply` 目前只有 host 模型测试。
5. **无 native 证据**：QEMU、实体 A53、1/2/4 CPU、CPU0 业务、SMP 抢占/迁移、
   PMU 实测完成费用上界、全 workspace、Chromium、正式 TestRegistry/oracle 均
   未运行。旧 89 ms / 1 ms 只是 I09 的候选 Profile 示例，不是通用承诺；本轮
   的测试使用明确的合成 profile 值。
