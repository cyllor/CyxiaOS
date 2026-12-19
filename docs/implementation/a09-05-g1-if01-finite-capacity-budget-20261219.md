# A09-05 / G1-IF-01 finite_capacity：CPU 预算与父域唯一账本实施准备

- 日期：2026-12-19
- 工作树：`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-a09-05-budget-20261219`
- 分支：`work/a09-05-budget-20261219`，起点 `fb6e0482db6916b4b799490afd7df9b0ede4b096`
- 性质：**implementation preparation note**。未改生产预算、调度、设计正文、`contracts/g1`、manifest 或工程门；未 commit。
- 正式状态（未改）：设计 `Proposed`，G0 `REVIEW_PENDING`，G1 `NOT_READY`，G2/G3/G4-QEMU/G5-ARCH `NOT_RUN`。
- 本文件回答的问题：G1-IF-01 的 `finite_capacity` 缺口还需要哪些 **有 owner 的有限字段/派生式**，当前代码为何不能满足，以及把 `Cpu0BudgetLedger` 改为父域/唯一账本的最小可审查路径、迁移/回滚与守恒验证。

## 0. 结论摘要

1. **`finite_capacity` 仍为 OPEN，本轮不能、也没有声称闭合它。** `contracts/g1/freeze_register.json` 的 G1-IF-01 八项 gap 全为 OPEN；`finite_capacity.required_artifact` 要求“合格 CPU 集合、每核可用供给、IRQ/恢复保留、主体配额由实际 profile 给出有限值并校验派生式”，exit condition 还要求版本化、有散列的规范、正反例、独立复核和绑定对象版本的批准记录（`freeze_register.json:577-582`）。
2. **当前 profile 候选 14/14 参数 `value: null`、`status: UNBOUND`**，`status: Proposed`、`deployment_profile_id: null`、`deployment_profile_sha256: null`（`contracts/g1/profile_candidate.json:1-103`）。没有任何可合法填入的部署数值；null 不是零、也不是无限（同文件 `necessary_constraints_not_sufficiency_proof`）。
3. **现有 `Cpu0BudgetLedger` 不是父域账本，而是“CPU0-only、单 active turn、固定 100 ms 窗、70 ms 总量、6 类固定配额、8 个固定角色配额”的串行参考账本。** 改动它要动窗口、类别上限、角色掩码、结算与调用点，不能靠改 `BUSINESS_MASK`、删 CPU0 断言或复制每核额度来“修”。
4. **`signed_resident::Budget` 只是同一个 `Cpu0BudgetLedger` 的 PMU 连续采样包装**；`run()` 断言 CPU0，`resident::ResidentBudget` 持有的是同一个被移入的账本，不是第二账本，也不是跨核账本。
5. **`crates/kernel-core/src/v0302/budget.rs` 已提供一部分可复用构件**（父 grant 一次 split 出 Ordinary/Recovery、可参数化 Cadence/Limit、逻辑 shard 委托、每 CPU 至多一个 Turn、实测区间结算、checkpoint/resume）。但它仍缺：每 CPU 供给账户、主体层次配额、作业 deadline 与 Turn 租约分离、以及把 CPU 资格与供给一起重验的入口；`debt_ns` 也不进入 `available_ns`（见 §2.3、§6）。
6. **12/19 的 completion-caller 候选是默认关闭的候选，不是已批准 Profile。** 它在 `CYXIA_COMPLETION_SUPPLY=1` 下把 GENERAL 根承诺从 90 ms 改为 `CPU_BUDGET_NS - RESERVE_NS = 89 ms`，并预付 `RESERVE_NS = 1 ms` 完成额度；默认构建完全不编译该路径。它没有给出 `eligible_cpu_count`、每核供给、主体配额等任何剖面数值，也明确写着 1 ms 上界仍需原生观测（分支 `work/v0303-f02-completion-caller-20261219`，提交 `b711eaea`、`ff31b59a`；二者都不是当前 HEAD 祖先）。
7. 因而本任务的交付是：**缺口清单 + 有 owner 的字段/派生式候选 + 最小父域账本路径 + 迁移/回滚/守恒验证设计**。真正的闭合还要 F01/F02/F12 等所有者提供实际 profile 数值、规范、正反例、独立复核与正式批准；本文件不代替这些。

## 1. 范围、合同映射与不变量

### 1.1 读过的设计/合同

- `docs/design/v0.30.3/01_总体架构设计.md`
  - 统一 CPU 池与可调度集合 A：CPU0 引导后与其他合格 CPU 同等（:31）；N1/I1–I3 要求“父作业预算只有一个记账权威”、迁移不改权限（:116、:259）。
  - 参数分类与六类跨册契约：部署配置和 CPU 资格归 SAD-00/F01/F02，并发预算守恒归 F12（:333、:337）。
- `docs/design/v0.30.3/02_架构决策与接口契约.md`
  - G1-IF-01 归属 F01/F02、消费者 F02/F08/F09/F12，**8 OPEN**（:317）。
- `docs/design/v0.30.3/分册/F01_原生启动与平台HAL.md`（平台能力/资格来源）。
- `docs/design/v0.30.3/分册/F02_CPU调度与进程管理.md`
  - `A=online∩healthy∩admitted`，`Eligible(t)=A∩affinity(t)∩feature_compatible(t)∩partition_allowed(t)`，CPU ID 不透明可稀疏；CPU0 无特权（:70）。
  - 每个关键服务/业务实体声明 R、Q、P 及相位、D、突发上界、最大并行度和可抢占边界；维护/IRQ/调度/恢复成本分别有账；ΣR/P 只是必要容量条件（:78）。
  - 业务硬预算受每个调度域实际容量约束，单位可核验 CPU 时间，窗口/比例来自 DeploymentProfile；迁移保留已消费预算、债务和周期（:82、:83）。
  - CPU 计账以实际执行时间为准，墙钟等待/阻塞/host steal 分开；公共 IRQ/维护记系统账户（:88）。
  - 同一 JobKey 的预算、截止和已消费不因抢占/重试/迁核/控制面重接/周期变化刷新（:59）。
  - REF-A53-QEMU-4 原 900 milli 单核承诺只是旧容量参考，不得照搬到每核（:707）。
  - V0.30.3 统一调度：CPU 预算周期、额度、并行度约束与时间单位由 DeploymentProfile 和 Budget 契约声明，**不绑定 100 ms/70 ms**；每个任务实际 CPU 区间唯一归账，域内多任务多核并行相加；不可归因 IRQ/维护进入独立有界系统账；墙钟期限与 CPU 消耗分开（:771-775）。
- `docs/design/v0.30.3/分册/F12_并发机制与分片资源账本.md`
  - 唯一账本是容量、委托、授权的唯一事实源；逻辑分片只持父级预扣额度，不新增物理池（:140）。
  - 容量非负、求和守恒；主体层次配额独立约束，跨分片委托不得越祖先；恢复/最后进度不进入普通可借池（:165）。
  - 主体配额 `Limit(g,q)=Uroot+Σ(Ui+Pi+Ai+Qi)+Xgq`（:169）；父子两维账只有共同 prepare/commit（:171）。
  - 账本/容量切换 `prepare→验证供给/祖先合同与旧义务→发布 config_epoch→排空旧委托→退休`（:209）。
  - RT 唯一父预算：普通/实时共享登记表；预留先于派发；核数不扩大正常预算；`普通结算量 + 未决租约上限 + 可用余额 = Q`（:223）。
  - §7.6 CPU 合同至少关联 R、Q、T 及相位、deadline/释放模型、p、w、时间域、供给来源、已耗/债务；父子周期不同时须以父供给下界与子需求/阻塞界共同准入（:325、:327）。
  - §7.7 原生预算接线须在权威门预扣、按实际执行计量结算、跨核消耗在同一授权下相加、未知不得当零（:382-386）。
- `docs/design/v0.30.3/03_需求与验收追溯矩阵.md`（相关需求条目上下文）。
- `docs/design/v0.30.3/04_实施阶段与开放事项.md`
  - RT §15 工作包：**WP-02 计量与派发适配**（分开作业 deadline、CPU 剩余额和 Turn 租约；补真实区间结算），**WP-04 所有权与共享服务**（独立上下文/地址空间保管和共享服务有界同步）。注意：此处指 04 §RT-15 的 WP-02/WP-04；R1 同名 WP 是不同工作包。二者常与 WP-10 的父 grant/子租约配套（:149、:151、:157-159）。
- `docs/design/v0.30.3/contracts/g1/freeze_register.json`（G1-IF-01、families、formal_gates、`artifact_kind: g1_preparation_register_not_runtime_schema`）。
- `docs/design/v0.30.3/contracts/g1/profile_candidate.json`（14 个 UNBOUND 与必要约束）。
- 代码：
  - `crates/kernel-core/src/control_plane/role_budget_v0199.rs`
  - `crates/kernel-core/src/control_plane/role_manifest_v0199.rs`
  - `crates/kernel-core/src/control_plane/cpu0_v0199.rs`
  - `crates/kernel-core/src/v0302/budget.rs`、`v0302/container.rs`、`v0302/scheduling/realtime.rs`
  - `kernel/src/arch/aarch64/production/signed_resident.rs`
  - `kernel/src/arch/aarch64/production/resident.rs`
  - `kernel/src/arch/aarch64/production/signed_business.rs`
  - `kernel/src/arch/aarch64/production/signed_budget_trace.rs`
  - `kernel/src/arch/aarch64/v0199_control_bringup.rs`
  - `crates/prototype/src/domains/tasks/scheduler.rs`
  - `crates/kernel-core/tests/sec_p03.rs`、`v0302_containers.rs`、`realtime.rs`、`realtime_strict.rs`
- 12/19 候选（只通过 `git show` 阅读，未 checkout、未修改）：
  - `work/v0303-f02-completion-caller-20261219`：`b711eaea`、`ff31b59a`，及其 `docs/implementation/f02-l09-completion-supply-20261219.md`。
  - `work/v0303-f02-unified-cpu-20261219`：`3939c570`，`crates/kernel-core/src/security/unified_cpu.rs`（仅确认它明确不建模 timing/reservation/migration/scheduler policy）。
- 现有证据：`docs/implementation/evidence/f02-rt-rerun-diagnosis-20261216/report.md:149-167,220-240`（Decision 500 μs 超支、宿主速度敏感，UNKNOWN 未定）。

### 1.2 必须保持的不变量 / 本任务非目标

- N1/I1–I3：每个可派发执行上下文至多一个有效执行所有者；**父作业/域只有一个记账权威**；迁移不得产生第二份可消费业务预算。
- 预算周期、额度、并行度、时间单位来自实际 `DeploymentProfile`/`Budget` 契约；不得把 100 ms/70 ms、90 ms、`WINDOW_NS/10`、900 milli、500 μs、8 ms 等代码/参考常量当作新 Profile 的已冻结值或按核复制。
- 实际执行计量；未知区间不得当 0；跨核消耗相加；IRQ/维护与恢复独立记账，不能重复扣/重复授。
- 本任务**非目标**：不改生产预算/调度代码、不改默认调度语义、不改 `docs/design`、`contracts/g1`、manifest 或任何 formal gate；不宣称 G1 通过；不运行 QEMU/实体/全 workspace/Chromium；不改主检出或其他 worktree；不 commit。

## 2. 当前实现审计

### 2.1 `Cpu0BudgetLedger` / `role_budget_v0199.rs`

模块头自述：**“CPU0-only shared control accounting for the V0.19.9 reference machine”**，每个派发在一个类别下预付，由串行 EL1 owner 持有，不信任模型给的时间/角色，不做调度迁移（`role_budget_v0199.rs:1-8`）。

固定常量与固定维度：

| 项 | 当前值/位置 | 审计含义 |
| --- | --- | --- |
| `WINDOW_NS` | `CPU_ACCOUNTING_WINDOW_NS = 100_000_000`（`crates/contracts/src/resource.rs:4`；`role_budget_v0199.rs:11` 重导出） | 全局固定 100 ms 窗，不是 profile 字段 |
| `LIMIT_NS` | `70_000_000`（:13） | 每窗总量固定 70 ms |
| `CLASS_LIMITS` | `[30_000_000, 8_000_000, 7_500_000, 8_000_000, 8_000_000, 8_500_000]`（:18-20） | 六类固定上限，和为 70 ms；无独立恢复池拆分 |
| `DECISION_DOMAIN_LIMIT_NS` | `500_000`（:14） | 每域 Decision 固定 500 μs |
| `KERNEL_COORDINATION_LIMIT_NS` | `2_000_000`（:17） | Coordination 8 ms 内固定 2 ms 给 EL1；注释称另 6 ms 属 model manager/supervisor |
| `ROLE_COUNT` | 8（`role_manifest_v0199.rs`） | 固定 8 个 native 角色 |

账本字段（`role_budget_v0199.rs:132-148`）：`window: Option<u64>`、`last_ns`、`serial`、**`active: Option<Turn>`（整个账本同时最多一个 active turn）**、`spent: [u64; 6]`、`role_spent: [u64; ROLE_COUNT]`、`kernel_coordination_spent`、`lifetime_spent: [u64; 6]`、`max_window_upper_ns`、`operations_seen: u16`、`security_count: u8`、`decision_spent: [u64; 15]`、`ordinary_closed`、`continuous`。

- **CPU0 hard gate**：`start_continuous`（:184）、`start_continuous_after_bootstrap_recovery`（:208）、`account_coordination_gap`（:303）、`reserve_validated_role_with_wall`（:539）、`reserve_indexed_role_with_wall`（:573）、`reserve_kernel_with_wall`（:628）、`reserve_readonly_diagnostic`（:646）、`settle_measured`（:774）、`settle`（:876）都以 `cpu != CONTROL_CPU` 拒绝。
- 准入（:680-745）：`requested == 0`、超过窗尾、超过 `LIMIT_NS − total`、超过 `CLASS_LIMITS[class]`、超过角色配额 `control_ns_per_100ms − role_spent`、超过 kernel coordination 子上限、以及 Operations/Security/Decision 的每域限制都会拒绝；`active.is_some()` 直接 `Busy`。这体现“单一串行 CPU0 owner”的语义，而不是可跨 CPU 并发的父域账。
- 结算：`settle_measured`（:766）要求连续区间段（≤64）、按窗的 `MeasuredSegment`、段总等于独立观测总量、原子 `verify_native`；超预算/跨窗/时钟异常等会置 `ordinary_closed` 并保留真实消费。标量 `settle`（:869）用保守整段归入末窗。窗切换只清当窗计数，不清 `lifetime_spent`、不清 `ordinary_closed`（`enter_window`:450-470）。
- **主体配额现状**：`NativeRoleManifest::validate_inventory` 要求 `online_mask == 0b1111`、所有 role `cpu_mask == CONTROL_MASK`、8 个 role 的 `control_ns_per_100ms > 0` 且 Operations ≤30 ms、Security ≤8 ms；`other_control_ns_per_100ms` 计入总和；`charge_ns = other + Σ role_quota` 必须 ≤ `CONTROL_NS_PER_100MS = 70 ms`（`role_manifest_v0199.rs:344-404`）。`other_control_ns_per_100ms` 被校验但**没有被账本按窗实际扣减**（只在 manifest 校验里求和）。这说明当前主体配额是固定角色表，不是按 profile/父域生成的层次。
- **缺失的 finite_capacity 维度**：没有 `eligible_cpu_set`、没有每 CPU 的可用供给/系统保留/已耗/在途账户、没有父域→子域/shards 的层次账户、没有独立 Recovery pool（Recovery 只是同一个 70 ms 总额内的第 5 类）、没有可变 `Cadence`/anchor/phase、没有 profile id/hash 绑定、没有 `Limit.parallel` 那样的显式并发许可（当前靠全局单 active 和类别内规则近似）。100 ms − 70 ms = 30 ms 的差额只是隐式余量，**不是**声明、绑定的 IRQ/maintenance 保留字段。

### 2.2 `signed_resident::Budget` 与 `Cpu0BudgetLedger` 的实际使用

- `kernel/src/arch/aarch64/production/signed_resident.rs:1168-1175`：`struct Budget { ledger: Cpu0BudgetLedger, continuous: Option<Continuous>, quiescent_boot: bool }`。`Continuous` 只保存采样 cursor/initial tick/initial spent/idle/trace，不是账本本身。
- `run()`（:4139）`assert_eq!(cpu::slot(), 0)`，:4144 `Cpu0BudgetLedger::new()`；`begin_boot`（:1180-1190）先 `start_continuous`，再 `reserve_kernel_with_wall(Class::Recovery, RECOVERY_NS=CLASS_LIMITS[Recovery]=8 ms, MAX_WALL_NS=50 ms)`（:159、:167）。`sample_gap`（:1281）用 `account_coordination_gap` 记录未归属协调区间；`settle_observing`（:1301）把 `actual > reserved` 转为 `Fault::Budget`、`overrun/crossed_window` 转为 `Fault::Deadline`。
- `resident.rs:44` `ResidentBudget` 也持 `Cpu0BudgetLedger`；`resident::run` 断言 CPU0 后 `serve(info, None, Cpu0BudgetLedger::new())`（:237-239）；`serve_with_queue`（:267）接收同一个 ledger 移入 `ResidentBudget`。**`signed_resident::Budget` 和 `resident::ResidentBudget` 是同一账本在不同阶段的持有者，不是双重计账。**
- `signed_budget_trace.rs:290-304` 仅只读用 `&Cpu0BudgetLedger` 生成封印/见证，不授额。
- `v0199_control_bringup.rs:242` 的 `BudgetMeter` 另持 `Cpu0BudgetLedger`，但受 `v0199-control-bringup`/`v0199-epoch-disk-selftest` feature 门控（`kernel/src/arch/aarch64/smp.rs:131-137`），不是默认路径。
- console `ResidentBudget` 经同一个 ledger 做 `reserve_readonly_diagnostic` / Recovery 诊断（`resident.rs:60-120`）。
- **默认 `signed_business.rs` 的 CPU 预算并不走这个 ledger**：它使用 `crates/prototype/src/domains/tasks/scheduler.rs` 的每 CPU `Cpu { spent, control_spent, credit, completion, ... }` 和固定 `CPU_BUDGET_NS`。因此当前实际系统里至少有这两套并存的计时结构；A09 的目标必须处理它们的权威关系，而不是再复制第三套。

### 2.3 `crates/kernel-core/src/v0302/budget.rs`（可复用的通用构件）

文件头说明：grant 的一次性登记、跨 service 中断保留、每账本串行访问；Recovery 有独立的 time/permit 分配，可与普通准入分开拥有；所有 cap 共享一个 period/phase；平台适配器须负责供给、deadline、执行器 fencing 和实际 CPU 时间（:1-8）。

已有能力：

- `Limit { cpu_ns, parallel }`；`fits_period` 要求 `(parallel == 0) == (cpu_ns == 0)` 且 `cpu_ns <= period_ns * parallel`（:40-53）。`parallel` 上限 `<= TURNS`（`new`:386-390）。
- `Cadence { timebase, anchor_ns, period_ns }`（:67-72）可参数化，不必 100 ms；`GrantRegistry::register` 在登记时一次性 `split`：`ordinary = total.deduct(recovery)`，并分别校验 `fits_period`（:131-156、:328-376）；**Recovery 不走 ordinary ledger**。
- `Shard { id, owner_epoch }` 是逻辑分片/一级委托，不是 CPU 身份；`delegate`（:478）从父 `direct.limit` 扣除子 `Limit`，校验余量 `fits_period` 以及父已用 permit 不超过剩余 `parallel`；子账本账户独立记账；父授子额只在父账记一次委托。
- `reserve`（:587）按 (shard, cpu) 预留，同一 CPU 同时只允许一个 turn（:602-607 扫 `turns`），按账户 `parallel` 许可和 `available_ns` 截断请求；`Turn` 的 `deadline = reserved_at_ns + reserved_ns`（:240-256）是**单次派发租约**，不是作业 deadline（04 §RT-15:149 的警告仍成立）。
- `settle`（:704）要求独立 `verify_stopped`、连续 `MeasuredSegment`、允许最多一段跨窗 tail；`charge = min(reserved_ns, before.cpu_ns)`，超出部分进入 `debt_ns`（u128）；`late`、`Unknown`、`quiescing` 都会让 `admissions_closed()` 关闭；`mark_unknown` 保守保留。
- `checkpoint`（:438）只能在无 turn、无 unknown 且时钟有效时交棒；`Handoff` 绑定 grant/pool/owner_epoch；`resume` 需独立 `verify_fenced`（:175-201）。`rebind_stopped_shard`（:552）需要旧 owner 停止证明（由调用者独立取得）且 shard 无 permit in use。
- `container::ContainerBudget::admit/reserve`（`v0302/container.rs:48-131`）示范了：父 `BudgetLedger` 用 `Shard` 做孩子准入、`topology.permits(cpu, requirements)` 做 CPU 资格重验、`limit.parallel <= cpus.len()`、并重验 `parent.key()`/holder/pool。**这是把“资格 + 父账委托”接在一起的候选骨架。**

仍缺/待决定：

- 没有每 CPU 的 supply account：`Account {limit, consumed_ns, held_ns, permits_in_use}`（:251-270）是 per-shard/per-direct 的，不是 per-CPU；`available_ns = limit.cpu_ns − consumed_ns − held_ns`，既不按 CPU 核算供给/系统保留，也不约束每核可用额度。
- 没有主体（subject/scope/class）层次与当前 Cpu0BudgetLedger 的角色/类别上限映射；`Shard` 只有一层委托。
- `debt_ns` 只进入 lifetime 累计和 `late` latch，**不进入 `available_ns` 扣减**；这是 F12 守恒语义需所有者确认的点（见 §6）。
- `Turn::deadline` 与作业 `deadline`、`cpu_remaining` 未分离（WP-02 的明确待办）。
- `v0302` 预算模块不受 `v0302-candidate` 门控（`v0302/mod.rs:5` 的 `pub mod budget` 在门控外；`v0302` 自身在 `v0303-realtime` 默认 feature 下编译），但除 `v0303-realtime-strict-selftest` / `v0302-candidate` 的模型测试/RT 试验外，未见它成为默认 signed_business/signed_resident 的权威；默认生产预算仍是 §2.2/§2.4 的两套。

### 2.4 默认任务的每 CPU Scheduler 预算（completion-caller 候选所在处）

- `crates/prototype/src/domains/tasks/scheduler.rs:20-25` 固定：`WINDOW_NS` 100 ms、`IRQ_MAINTENANCE_RESERVE_NS = WINDOW_NS/10`、`CPU_BUDGET_NS = WINDOW_NS − IRQ_MAINTENANCE_RESERVE_NS`（90 ms）、`CONTROL_BUDGET_NS = WINDOW_NS * 7 / 10`（70 ms）。
- 每 CPU `Cpu { window, spent, groups, credit, completion, control_spent, carry_* , ... }`（:233-258）；`CpuLayout::permits` 以 `business_mask & healthy_mask & 1<<cpu` 和 generation != 0 判断（:47-56）。
- `dispatch_inner`（:1096 起）验证：窗余量 `< headroom_ns` 返回 `None`；`spent >= CPU_BUDGET_NS` 拒绝；有 completion 时校验 `spent + promised + completion <= CPU_BUDGET_NS` 且 `control_spent + completion <= CONTROL_BUDGET_NS`（:1124-1137）。这是“当前实现的 90/70 硬承诺”的来源，但它不是 `DeploymentProfile` 值。
- 12/19 completion-caller 候选（`work/v0303-f02-completion-caller-20261219`，从 `a58d48a1` 起，不是 `fb6e0482` 祖先）：
  - 通过 `CYXIA_COMPLETION_SUPPLY` build.rs 门默认关闭；非默认路径下不改 `scheduler.rs`、`task_services`、`settlement*`、邮箱/RT 路径。
  - 默认构建仍走原 `dispatch_with_window_headroom` 和 90 ms 根承诺。门开启且 GENERAL-only 时，把 `prepare()` 的根 `budget_ns` 从 `CPU_BUDGET_NS` 减 `RESERVE_NS = 1_000_000`（89 ms），并调用 `dispatch_with_completion_reserve(..., completion_ns = 1 ms)`，由原 scheduler 同账本预付；对 RT/task-service/file/network profile 编译期 `compile_error!`。
  - 候选文档自述：**默认 native profiles 都把 90 ms 完整承诺给线程，配对完成 API 必然 `Ok(None)`**；“89 ms + 1 ms”是**候选 Profile，不是已批准部署配置**；完成实际费用上界（1 ms 是否够）需真实 AArch64/QEMU 观测；未在 QEMU 启动；F02-01/G3 仍 OPEN（该分支 `docs/implementation/f02-l09-completion-supply-20261219.md`）。
  - 结论：它证明了“需要先有可消费容量，才能谈预付完成”，但**没有也不可能闭合 finite_capacity**：1 ms 是从旧 90 ms 里挪的，不是 profile 值；没有 eligible CPU 集合/每核供给/主体配额/IRQ 保留/派生式。
- 12/19 `work/v0303-f02-unified-cpu-20261219`（`3939c570`）只给了 typed eligibility 模型（`security/unified_cpu.rs`），其模块文档明确 “Timing, reservation, migration and scheduler policy are not modelled here”；同样不能补 finite_capacity。

### 2.5 `contracts/g1/profile_candidate.json` 的 14 个 UNBOUND

`grep -c '"status": "UNBOUND"'` = **14**。文件 `status: Proposed`、`parameters_are_runtime_schema: false`、`finite_model_constants_are_deployment_values: false`、`deployment_profile_id/hash: null`、`G1: NOT_READY`。`necessary_constraints_not_sufficiency_proof` 明确：

- 每个启用能力所依赖参数必须有**有限、类型正确、带单位和来源**的值；null 不代表零或无限。
- `recovery_cpu_reserve_ns <= cpu_budget_total_ns <= eligible_cpu_count * accounting_period_ns` **只是必要容量界**，不代替可调度性或宿主供给证明。
- `reserved + in_flight + queued <= capacity` 按每类互斥计账户独立检查。
- `counter_bit_width` 须逐对象绑定并冻结 checked 溢出策略，不能以单一宽度覆盖全部旧封包。
- 实际 CPU/对象/队列/恢复记录总内存另按冻结布局计量；本表不宣称可部署。

### 2.6 现有证据说明“旧常数不是供给证明”

HEAD `fb6e0482` 的 `docs/implementation/evidence/f02-rt-rerun-diagnosis-20261216/report.md:149-167,220-240` 记录：periodic-on Decision turn 实际 CPU 约 518,503 ns，超过 `DECISION_DOMAIN_LIMIT_NS = 500 μs`，`Fault::Budget`；跨 QEMU 构建可复现，**宿主速度敏感**，同一字节在安静/Linux 宿主是否 ≤500 μs 仍为 UNKNOWN。该证据没有改任何预算/阈值；它反而说明把旧常量（500 μs、8 ms 等）直接写成新 profile 值或“已验证供给”不成立。

## 3. finite_capacity 所需的有 owner 字段与派生式（候选，未冻结）

### 3.1 现有 14 个 profile 参数

“Owner”列是按 01 §14.2 / 02 职责矩阵和消费点给出的**建议归属，须在 G1 批准记录中正式确认**，不是本文件授予的所有权。当前全部值均为 `null` / `UNBOUND`。

| 参数 | 单位 | 建议 owner | 对 finite_capacity 的作用与有限值要求 |
| --- | --- | --- | --- |
| `eligible_cpu_count` | count | F01/F02 | 必须等于绑定的合格 CPU 集合 `C` 的基数；不能只填一个数而不绑定集合/代际（见 §3.2）。空资格时不得把 0 当无限；任何 `Q>0` 而 `n=0` 应拒绝。 |
| `accounting_period_ns` | ns | F02/F12（时基来源 F09） | 必须 `> 0` 的有限周期；与 `Cadence.timebase/anchor_ns/phase` 同一时基单位；不得回退 100 ms。 |
| `cpu_budget_total_ns` | ns | F02/F12 | 每窗跨合格 CPU 聚合的已授执行额度；有限且满足下方必要界；需带供给来源和逐 CPU 分解决定。 |
| `recovery_cpu_reserve_ns` | ns | F02/F12（恢复工作内容 F06/F14） | `0 ≤ R ≤ Q`；必须与普通额度分离成独立 pool，且需另行给出恢复并行许可/记录容量；不得来自普通可借池。 |
| `admission_capacity` | records | F12/F02 | 真实受理身份与去重记录容量；有限 count；与 `reserved+in_flight+queued ≤ capacity` 逐类检查。 |
| `completion_capacity` | records | F12/F02/F14 | 副作用前可预留的真实完成记录容量；必须与 admission 分开计账并预留。 |
| `recovery_record_capacity` | records | F12/F14 | 迁移 UNKNOWN 前实际预留的恢复记录容量；必须独立于普通完成槽。 |
| `advice_active_capacity` | records | F11/F12 | 可选建议/Finding 未退休记录上限；有限 count；不进入普通 CPU 供给。 |
| `advice_stream_capacity` | streams | F11/F12 | 受保护建议流及退休水位元数据上限；有限 count；有界目录。 |
| `audit_segment_capacity` | segments | F13/F14/F12 | 含旧 CPU 代际的审计段保留容量；有限 count。 |
| `dma_descriptor_capacity` | descriptors | F08/F12 | 具体后端物理描述符可用上界；有限 count；需与真实后端绑定。 |
| `irq_disabled_budget_ns` | ns | F01/F08/F09 | 目标平台声明的最大连续关中断**延迟**预算；它是延迟界，**不等于**下面缺失的每窗 IRQ/maintenance **时间配额**；不能混用或替代。 |
| `result_retention_ns` | ns | F02/F12/F14 | 终态查询/回执的有界保留政策；有限 ns；需说明是否包含旧代际。 |
| `counter_bit_width` | bits | F09/F01（按计数器对象） | 必须逐实际计数器绑定宽度、时基/频率、单调性与 checked 溢出策略；不能用单一值覆盖全部旧封包。 |

### 3.2 finite_capacity 还缺的字段（建议新增/补充，均非已冻结）

现有 14 个参数中**没有**以下必需品，因此即使把它们全部填数也还不足以表达“合格 CPU 集合、每核可用供给、IRQ/恢复保留、主体配额”：

| 候选字段（名称仅候选） | 建议 owner | 必需语义 / 有限值 |
| --- | --- | --- |
| `eligible_cpu_set[]`（每项 `{cpu_id, generation}`） | F01/F02 | 绑定的池 A 的精确成员与代际；`eligible_cpu_count = len(eligible_cpu_set)` 的派生来源。CPU id 可为稀疏、0 不特殊。集合还要绑定 `topology_epoch` 与配置/能力快照代际（F02:70）。若按任务区分，应表达 `Eligible(t) = A ∩ affinity(t) ∩ feature_compatible(t) ∩ partition_allowed(t)` 的输入，而不是把全局池大小当每任务资格数。 |
| `per_cpu_supply_ns[]`（每 cpu） | F01/F08/F09/F02/F12 | 每个合格 CPU 在该周期可授给主体的有限 CPU 时间上界；需与真实硬件/后端供给来源、频率/时基、电源/热状态绑定。不能按 `count × 旧单核值` 推导。 |
| `per_cpu_system_reserve_ns[]`（IRQ/maintenance/不可归因系统账） | F01/F08/F09/F02 | 每 CPU 独立于主体配额的有限保留；F02:88/F12:165 要求公共 IRQ/维护独立计账，当前 profile 只有 `irq_disabled_budget_ns` 这一延迟界，**无此时间配额字段**。 |
| `cadence_timebase` / `anchor_ns` / `phase_ns` | F09/F02 | `v0302::budget::Cadence` 需要 timebase、anchor、period；缺它们无法由 profile 构造统一的 period/phase。 |
| 每主体配额记录（`subject_id+generation`, `class/kind`, `R_ns`, `Q_ns`, `T_ns`, `phase_ns`, `D_ns`, `burst_ns`, `max_parallelism`, `weight`, `preemptible_boundary`, `supply_source`） | F02（契约）/F12（守恒） | F02:78 与 F12:325 明列；当前 profile 无主体配额字段。现有 8 role 的 `control_ns_per_100ms`、`other_control_ns_per_100ms`、`DECISION_DOMAIN_LIMIT_NS`、`KERNEL_COORDINATION_LIMIT_NS`、Operations/Security 每域限制等都只是旧代码常量/清单字段，需要映射或由所有者裁决是否保留，不能隐藏成默认值。 |
| 恢复并行许可 / record 与 time 的绑定 | F12/F02/F14 | 仅有 `recovery_cpu_reserve_ns` 是时间，F12:327 要求“时间额度足够不能替代并发许可”；需明确恢复可并发的槽/许可上界及与 `recovery_record_capacity` 的关系。 |
| profile 证明元数据：`deployment_profile_id`、`profile_sha256`、`config_epoch`、来源对象散列/版本、适用范围（构建/平台/后端/拓扑） | F01/F02/F12/F15 | exit condition 要“精确、版本化且有散列”并绑定批准对象及依赖；当前候选的 id/hash 为 null，参数本身也没有 owner/source/hash 字段。 |

### 3.3 候选派生式（只作必要条件，统一用 checked 整数/`u128`）

记 `C` = 绑定的合格 CPU 集合，`n = |C|`，`T = accounting_period_ns`，`Q = cpu_budget_total_ns`，`R = recovery_cpu_reserve_ns`，`S_c = per_cpu_supply_ns[c]`，`I_c = per_cpu_system_reserve_ns[c]`，普通池 `O = Q − R`。

必须至少能校验（**具体等式/不等式形态由 owner 冻结；下列为候选建议，不是正式规范**）：

```
n == |C|
T > 0
0 <= R <= Q
Q <= n * T                                  // profile_candidate 已有必要界
Q <= Σ_{c∈C} S_c                            // 供给分摊不得凭空大于逐核可用
S_c >= 0 且 0 <= I_c                         // 每个合格 CPU；S_c == 0 时拒绝新预留，不等于自动撤销资格
S_c + I_c <= T                              // 同周期、同时基；若 owner 定义全分配则为 ==
R 由独立 recovery pool 记账，O = Q - R 不与 R 互借
每个主体 i：0 <= R_i <= Q_i；R_i/Q_i 与 T/phase/D/burst/max_parallelism 都有有限值
每 CPU：consumed_c + held_c <= S_c（含保留/在途/未决）
root：consumed + held <= Q（分 ordinary/recovery 各别成立）
Σ_i R_i 对给定亲和/并行/阻塞/期限的可实现性 <= 实际可授供给  // 必要，不充分
```

- `Q <= n·T` 本身明确“只是必要容量界，不代替可调度性或宿主供给证明”（profile_candidate 原文）。即使全部不等式通过，也必须用 F02 的 deadline/affinity/parallelism/阻塞界与经认证的真实供给判定。
- 不能让 `eligible_cpu_count=0` 时 `Q=0` 被当作“不限制”；空资格必须拒绝新准入（与 F01/F02 的未知/空集合语义一致）。
- `R` 的时间值不够决定恢复可否运行：F12:327 要求并发许可账户独立守恒；需 `recovery` 的 `parallel`/记录容量。
- `max_parallelism` 在当前“每 CPU 至多一个 turn”的账本语义下还需满足 `max_parallelism_i <= |Eligible_i|`（对独占执行）；若允许每核多 turn，owner 必须给出新的许可/计费证明，不能默认为真。
- 任何单位不能混加：ns 只比 ns、record 只比 record；`milli-core/100ms` 只是 REF 表示示例，不得成为新 profile 的默认量纲。

### 3.4 不是 profile 值的常量（禁止直接填进 finite_capacity）

以下都来自旧代码/REF 或候选，不是本轮可冻结的实际 profile 值：100 ms（`resource.rs:4`）、70 ms、6 个 `CLASS_LIMITS`、500 μs、2 ms、8 ms、30 ms、`WINDOW_NS/10`、90 ms `CPU_BUDGET_NS`、`CONTROL_BUDGET_NS`、completion 候选的 89 ms/1 ms/`RESERVE_NS`、REF-A53-QEMU-4 的 900 milli/核、64 线程/16 组/80×32B 等参考值（F02:707、:727-729）。如需复用某个旧值，必须由 owner 把它作为**新的实际 profile 参数**重新给出单位、范围、来源/测量证据、适用拓扑、版本与散列，并完成独立复核。

## 4. 把 `Cpu0BudgetLedger` 改为父域/唯一账本的最小路径（候选，未实施）

> 本节按 04 §RT-15 的 WP-02（计量与派发适配）与 WP-04（所有权与共享服务）组织；R1 的同名 WP-02/04 是不同工作包。最小路径的原则是：**先有一个受保护的父域账本和可验证的委托/结算，再替换调用点；默认路径不变，旧账本保留为参考/回退。**

### 4.1 前置（没有这些不要写生产实现）

1. F01/F02/F12 正式冻结 §3 的字段与派生式，**写入真实 `DeploymentProfile` 数值与散列**；F09/F08/F13/F14 补齐时基/IRQ/审计/恢复字段。
2. `G1-IF-01` 的 `authority`、`lifecycle_and_linearization`、`encoding_and_compatibility`、`migration_and_retirement` 等其余七项至少给出可复核规范；尤其 CPU 资格/代际/生命周期和唯一 ledger owner 的 authority 定义，不能只补数值。
3. 独立复核结果 + 批准记录绑定对象版本和依赖；本轮没有这些，因此只能是**准备**。

### 4.2 目标数据形状（候选，不新增 wire）

```
DomainLedger {
  binding: { profile_id, profile_sha256, config_epoch, authority_epoch, topology_epoch,
             boot_epoch, domain: Identity+generation },
  cadence: Cadence { timebase, anchor_ns, period_ns },   // 来自实际 profile
  ordinary: Account,             // Q - R
  recovery: Account,             // R，独立 pool，不能从 ordinary 借
  cpus: [Option<CpuAccount>; N], // { CpuRef+generation, supply_ns, system_reserve_ns,
                                 //   consumed_ns, held_ns, permits_in_use, closed_reason }
  subjects: [Option<SubjectAccount>; M], // R/Q/T/phase/D/burst/parallel/class + consumed/held
  children: [Option<(Shard, Account)>; SHARDS], // 父级预扣的逻辑分片/子域
  turns: [Option<InFlight>; TURNS],
  lifetime, debt, late, quiescing, owner_epoch
}
```

要点：**只有一个 root 账户有最终作者/提交权**；每 CPU/每主体/每子分片都只是 root 的预扣/委托视图，不得成为第二个可分配池（F12:140、:169、:327）。

### 4.3 实施步骤（建议顺序）

1. **新建非默认候选类型**（建议位置 `crates/kernel-core/src/v0302/budget/domain.rs` 或同级新模块；此处仅为候选路径，未创建）。先把现有 `BudgetLedger` 的 `Account`/`Cadence`/`Limit`/`Interval`/`MeasuredSegment`/`checkpoint` 作为构件复用；不要直接改 `v0302::budget::BudgetLedger` 的既有 RT 语义和默认调用点。
2. **加入每 CPU 供给账户与资格重验**：`CpuAccount` 的 `supply_ns`/`system_reserve_ns` 必须来自实际 profile 与拓扑；`reserve(subject, cpu, now, requested)` 同时检查 `CpuRef.generation`、F01/F02 的 `Eligible(t)`、CPU 供给 `consumed+held < supply`、root ordinary/recovery 余额、subject 配额和 `parallel`。参考 `ContainerBudget::reserve` 的资格/父 key 重验，但把 `topology.permits` 扩展为带供给的判定；不得用 `cpu < N` 或“CPU0 特殊”替代。
3. **父域主体层次**：在 root 上为当前旧维度建立临时映射——6 个 class、8 个 role、`other_control_ns_per_100ms`、`KERNEL_COORDINATION_LIMIT_NS`、`DECISION_DOMAIN_LIMIT_NS`、Operations/Security 每域限制——全部变成显式的 subject/channel 配额；**旧默认路径不改，先让候选在测试中逐项对照旧账本**。委托时遵守 `direct.limit + Σ child.limit == initial limit` 和 `direct.permits + Σ child.parallel == initial permits`（`delegate`:478-510 已这样做），父只记一次委托、子消费不重复计入祖先（F12:169）。
4. **WP-02 计量/派发分离**：新增 `job_deadline`、`cpu_remaining_ns` 与 `turn_deadline/reserved_ns` 字段，保持 `Turn::deadline` 仅为单次派发租约（04 §RT-15:138 的关键约束）；`settle` 用现有 `ExecutionSample`/`Interval` 实测区间（`budget.rs:287-323` 的四舍五入、`measured_parts` 的边界/tail 规则）；未知样本保留原预留、不得零扣费；超预算/跨窗/debt 的关闭策略不得放宽。
5. **WP-04 所有权/交接**：root ledger 由一个受保护 owner 串行持有；若初始仍放在 CPU0 EL1（为了最小差异），也必须把“CPU0”当作**当前 owner 位置**而不是身份特权；其他 CPU 只能使用预先委托的子账户或把实测结算交回 root。owner 迁移必须走 `checkpoint`/`Handoff`/`resume`：先关源新派发、取得源停止/上下文保存证明、再原子切换 `owner_epoch` 与位置（F02:83、:648、:719；F12:209；`budget.rs:438-468`）。不得把 `Cpu0BudgetLedger` 直接复制成每核一份。
6. **调用点替换**：
   - 先在 `signed_resident::Budget`/`ResidentBudget` 的单一持有链上套候选 `DomainBudget`（仍断言 CPU 位置以防误用，但逻辑上由 profile 决定资格，且能迁移）；`Budget` 的连续采样/归因保持，`Fault::Budget/Deadline` 语义不变。
   - 再把默认 `signed_business` 的每 CPU Scheduler 预算改造成**只持父域的预扣租约**，不再自己构成独立 root 账本；在切换前把当前窗口的 `spent/promised/control_spent/completion` 一次性记入 root（见 §5）。未切换前不得双写。
   - `v0302` 的 RT 试验、`container`、`strict` 继续使用既有 `BudgetLedger` 语义；除非另获 owner 批准，不能顺手改它们的默认行为。
7. **门/默认**：候选用默认关闭的 feature/配置门；默认构建对应字符不变（新增模块不编译、无二进制布局变化）。只有正式 G1/Profile 批准后才允许在设备/部署启用；启用和回滚分别记录。

### 4.4 明确不做

- 不把 `LIMIT_NS`/`CLASS_LIMITS` 改成参数后再按核复制；不把 90 ms、70 ms、900 milli 当默认；不修改 `BUSINESS_MASK`/`CONTROL_MASK` 以“通过”。
- 不让 `Cpu0BudgetLedger`、每 CPU Scheduler 和 v0302 budget 三者并行成为同一 scope 的可写账本；切换只允许受控 quiescent cutover。
- 不在本轮改 `docs/design`、`contracts/g1` 或 formal gate。

## 5. 迁移 / 回滚（最小、可证）

### 5.1 迁移前置（全部满足才提交）

- 新旧账本同一 `boot_epoch`/`timebase`/`period_ns`/`anchor`，`profile_id+sha256`、`config_epoch`、`authority_epoch` 相同且已重验；
- 旧账本 `admissions_closed()` 已关新准入（或目标窗口外拒绝），**无 active turn、无 Unknown、无 held/debt**；`checkpoint` 成功返回 Handoff（`budget.rs:438`）；
- 新账本已按目标 profile 建好普通/恢复 pool、每 CPU supply、主体配额；重新校验 F01/F02 的资格/代际/健康/affinity/feature/partition；
- 源 owner 有独立停止/上下文保存证明，`previous_owner != next_owner` 且 `next_owner > previous_owner`；`resume` 的 `verify_fenced` 能独立验证（`budget.rs:175-201`）；
- 只在一个对齐周期边界切换（最小路径禁止在途 turn 迁移；如必须迁移，保持原 turn 标识/期限/持有者，按原键结算，不能复制或重置）。

### 5.2 迁移记录与计数搬运

受保护内存（同次 boot）保存 `MigrationRecord`：

- `boot_epoch`、`from_ledger_id/to_ledger_id`、`domain`、`profile_sha256`、`config_epoch`、`authority_epoch`、`owner_epoch`、`topology_epoch`、`window_start/end`；
- `lifetime_spent[6]`、各 `subject` lifetime/本窗消费、`role_spent`、`decision_spent`、`kernel_coordination_spent`、`debt_ns`、`late/ordinary_closed`、`max_window_upper_ns`；恢复 pool 的已耗/预留；
- 累计/在途/UNKNOWN 条数与 `admission/completion/recovery_record` 容量占用；
- 源 ledger 的只读封印、目标 ledger 的初始值、摘要/版本。`lifetime` 与 `debt` 永不重置；新窗只按设计清零当窗消费，不能丢累计。

提交后：旧账本写关（只读保留直到所有已登记义务退休/对账），新账本唯一可写。**禁止双写**；旧账本任何未结义务必须保留，不能因为 migration 就释放。

配置事务按 F12:209：`prepare` 新供给/祖先合同/旧义务 → 验证 → 发布 `config_epoch` → 排空旧委托 → 退休；准备态不可消费；回滚不得复活已撤销或降低 generation 水位。

### 5.3 回滚路径

- **默认路径**：未启用候选门时，回滚就是保持/关闭 feature；原 `Cpu0BudgetLedger` 与 `ResidentBudget` 原代码不变，不产生数据格式变化。
- **已启用后**：先关闭新账本的新准入，排空并结清所有 active/UNKNOWN/hold；在周期边界做反向记录（同 5.2 的累计/当窗/debt/容量占用，不得清零）。**若新账本只在 CPU0 有消费**，旧单 CPU 账本可以按原字段接收；**若已有跨 CPU 消费，旧 `Cpu0BudgetLedger` 没有每 CPU 维度，不能无损表示**：此时只能保留新账本为只读/恢复路径继续结清，或按获批新版本迁移回一个兼容读者；不得直接丢弃每核历史或把多核消费合并成假值。
- 无法证明静止/对账（UNKNOWN、源未停、跨代际旧义务、容量不足）→ `Busy`/拒绝切换并保持关闭，不清账、不重放；不得靠超时认定停止（F12:118、:209）。

## 6. 守恒验证（候选检查，不是已实现 oracle）

### 6.1 不变量（对每一次状态转换/每个事件都检查）

1. **单 root 与 pool 分离**：`ordinary.limit + recovery.limit == Q`；`ordinary.limit = Q − R`；ordinary 不得借 recovery，反之亦然；两者合计消费不超过 Q。
2. **逐 CPU 供给**：`0 ≤ consumed_c + held_c ≤ S_c`；`Σ_c S_c ≤ Σ_c T`（且 `Q ≤ Σ_c S_c`）；`S_c + I_c` 的周期分派由 owner 冻结；`reserved/held/inflight ≤ S_c − consumed`；每 CPU 同时最多一个有效执行 owner（`budget.rs:602-607` 的每 CPU turn 约束）。
3. **主体配额**：每个 subject `held + consumed ≤ Q_i`、`permits_in_use ≤ p_i`；`Σ_i R_i` 对给定 affinity/并行/期限的硬供给约束成立；委托：`direct.limit + Σ child.limit == initial root limit`，`direct.permits + Σ child.parallel == initial`；父只记一次委托；子消费汇总不改变父消费（`budget.rs:478-510` 的 `deduct` 语义）。
4. **时间/计量**：`actual = Σ MeasuredSegment.cpu_ns` 必须等于独立观测总量（`role_budget_v0199.rs` 的 `settle_measured`:777-803）；段连续、不跨段跳窗（最多一个跨窗 tail）；`actual = charged + debt`（`budget.rs:732-747`）；`charged ≤ reserved`；`lifetime` 单调；`debt` 不清除；`max_window_upper_ns ≤ LIMIT`（旧账本）且窗口总消费 ≤ 窗口上限。
5. **关闭/未知**：`late`/跨窗/`Unknown`/`quiescing` 后 `admissions_closed()` 为真且窗滚回不放开；未知保留原预留，不能零扣/重发；`mark_unknown` 后不能创建第二许可。
6. **迁移**：`lifetime_new + lifetime_old` 不重复；`consumed_new_window + consumed_old_same_window ==` 迁移前合计；`debt` 与 `held` 逐项搬运；migration 前后 CPU/owner 唯一；不得有两条 ledger 同时可写同一 scope。
7. **容量**：每类记录账户独立 `reserved + in_flight + queued ≤ capacity`；completion/recovery 服务预留先于副作用；满槽拒绝且不回落旧路径偷偷受理。
8. **profile**：`profile_id/sha256`、`config_epoch`、`authority_epoch`、`topology_epoch`、CPU generation 在提交门重验；上述所有 `*_ns` 同单位，checked 加法（`u64` 窗口、`u128` lifetime/debt）；`counter_bit_width` 按对象做最大值与 overflow 拒绝，绝不回绕。
9. **旧 `debt_ns` 的问题需明确**：`budget.rs` 的 `debt_ns` 只记 lifetime 并靠 `late` 关新准入，`Account.available_ns()` 不扣 debt（:268-270、:526-528）；F12:165/223 的守恒式如何对待 debt 需 F12 冻结。新账本必须在规范中给出 debt 归属（从哪一窗/池扣、是否阻挡退回普通）后才能称为守恒闭合。

### 6.2 独立判定（G1-IF-01 `independent_oracle` 的另一 Open gap）

- 判定器不复用被审账本代码：输入是受保护的 trace（`(window, cpu_id+gen, subject, class, kind, delta, deadline, measured interval)` 和 profile/config hash），独立重算 §6.1 的所有等式/不等式、owner 唯一、资格有效、CPU 计费守恒；实体的真实停止另有证据。
- 需为正则/反例向量（`positive_negative_vectors` gap 的部分）：空资格、`n=1`、CPU0 业务、稀疏 CPU id、generation 耗尽、guest pause/steal、跨窗/迟到、reserved=capacity 边界、重复 dispatch、源未停不能迁移、子委托超额、`R>Q`/`Q>n·T`/逐核供给超额、counter 溢出。**本文件只列验证设计，没有产生或运行独立 oracle。**

### 6.3 现有可复用的测试位置（本轮未运行）

- `crates/kernel-core/tests/v0302_containers.rs`（容器 budget 委托/资格）、`v0302_resources.rs`、`realtime.rs`、`realtime_strict.rs`。
- `crates/kernel-core/src/control_plane/role_budget_v0199.rs` 的单元测试（角色/类别/预算/窗口规则）；`crates/kernel-core/tests/sec_p03.rs:140` 用 `Cpu0BudgetLedger` 做 Recovery+调度交互。
- 这些只能作为后续候选测试的起点；**本轮是静态审计/文档，未编译或运行它们**，不能据此声称任何行为已验证。

## 7. Gap 清单与停止条件

### 7.1 G1-IF-01 八项（全部 OPEN，未改状态）

| gap kind | 状态 | 与本审计的关系 |
| --- | --- | --- |
| `semantic_fields` | OPEN | §3 的字段/语义是候选输入，仍需 F01/F02 版本化规范。 |
| `authority` | OPEN | 父域 root 的唯一 owner/本地管理入口必须由所有者冻结；CPU 位置不授权。 |
| `lifecycle_and_linearization` | OPEN | 资格状态、停止证明、owner_epoch 切换、迁移顺序未冻结。 |
| `encoding_and_compatibility` | OPEN | 资格集合/CPU 集合/版本/能力记录的宽度、端序、对齐、最大元素数未冻结；本文件的字段名非 wire。 |
| **`finite_capacity`** | **OPEN** | **本文主体：14 个 UNBOUND + 缺 per-CPU supply/system reserve/subject quota/timebase 等；无真实 profile 数值/派生式/批准。** |
| `positive_negative_vectors` | OPEN | §6.2/§3 给出建议向量，未产生/未复核。 |
| `independent_oracle` | OPEN | §6.2 只给独立判定设计，未实现/未运行。 |
| `migration_and_retirement` | OPEN | §5 给候选迁移/回滚语义，未实现/未独立证明。 |

### 7.2 finite_capacity 的阻塞项（给 owner 的明确请求）

1. F01/F02：给出绑定的合格 CPU **集合（id+generation，可稀疏，CPU0 不特殊）** 及其与 A/Eligible 的派生、拓扑/配置代际、空资格与未知态拒绝语义。
2. F09/F02/F12：给出 `accounting_period_ns`、timebase/anchor/phase；F01/F08/F09：给出每 CPU 可用供给 `per_cpu_supply_ns[]` 与每 CPU IRQ/维护系统保留（区别于 `irq_disabled_budget_ns` 这个延迟界），来源为实际硬件/平台/后端且有测量或规范依据。
3. F02/F12：给出 `cpu_budget_total_ns`、`recovery_cpu_reserve_ns`、普通/恢复 pool 的分摊与派生式、恢复并行许可/记录容量；给出每主体的 R/Q/T/phase/D/burst/max_parallelism/class 及其从旧角色/类别到新主体的映射或保留裁决。
4. F12/F02/F14：给出 `admission_capacity`、`completion_capacity`、`recovery_record_capacity` 与独立 `reserved+in_flight+queued≤capacity` 校验；F13/F11/F08 对审计/建议/DMA 等剩余参数各自绑定。
5. F01/F02/F12/F15：提供带 `profile_id/sha256`、owner/source/版本/适用范围的参数记录，派生式正反例和独立复核；无这些不改代码、不写默认值。

**停止条件**：若任何上述字段仍为 null/UNBOUND、或 owner 未授权默认接线，则 A09 预算实施停留在本准备文档；不得用旧 90 ms/70 ms 或候选 1 ms/89 ms 填充，不得改 gate，不得宣称 `finite_capacity` 或 G1 通过。

## 8. 本次实际验证（静态）

以下命令均在上述工作树内执行，只读：

| 命令 | 退出码/结果 |
| --- | --- |
| `git rev-parse HEAD` | `fb6e0482db6916b4b799490afd7df9b0ede4b096` |
| `grep -c '"status": "UNBOUND"' docs/design/v0.30.3/contracts/g1/profile_candidate.json` | `14` |
| `git merge-base --is-ancestor work/v0303-f02-completion-caller-20261219 HEAD; echo $?` | `1`（不是当前 HEAD 祖先） |
| `python3` 求和 `CLASS_LIMITS` | `70000000` ns（与 `LIMIT_NS` 一致；仅证明旧常数关系，非新 profile 值） |
| `git diff --check`（写本文档后） | 退出码 0；文档仅新增，无尾随空白 |
| `git status --short` | 仅本文件为新增：`?? docs/implementation/a09-05-g1-if01-finite-capacity-budget-20261219.md` |

未运行：任何 cargo build/test、QEMU、实体 A53、profiling、全 workspace、Chromium、Schema/迁移执行。理由：本任务是文档/准备；没有改动可编译代码，避免与并行 worker 共用 target 的构建争用，且无 owner 冻结数值可验。

## 9. 交付物

- `docs/implementation/a09-05-g1-if01-finite-capacity-budget-20261219.md`（本文件）：审计 + 字段/owner/派生式候选 + 父域唯一账本最小路径 + 迁移/回滚 + 守恒验证 + gap 清单。
- 未改其他文件、未 commit。
