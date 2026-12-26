# R7.10 owner 决策包：R2-ICD-015 F04.WaitEnroll

## Owner 裁决（2026-12-26）

> 本段是第16轮落账的当前状态；下文 §0–§8（含 `bound=0`、默认关闭、待 owner 签字、
> “Q1–Q4 未完成”等）保留 2026-12-26 00:05 的原文，不再代表当前状态。依据
> `v040-owner-decisions-20261226.md` D1/D2（用户 2026-12-26 07:22 CST 授权“按你的
> 建议裁决”），完整汇总见 `v040-f04-owner-signoff-round16-20261226.md`。

**D1 — F04.WaitEnroll / F04.ResultAck 窄 BOUND：Q1–Q5**

- **Q1 = 接受当前 default-enabled 状态，不 revert**：`v040-ipc-wait-bridge-trial` 留在
  `kernel/Cargo.toml` default（仅 `cyxia_startup_catalog` signed 构建实际编译），接受
  signed `Objects::receive` blocking-empty 路径为 `F04.WaitEnroll` 的唯一 BOUND 入口；
  这取代原 Q1 的“feature 仍默认关”条件。
- **Q2 = `Objects::receive`**（`kernel/src/arch/aarch64/production/signed_syscalls.rs`）；
  `RecvWaitBridge::enroll_blocking_recv` 是内部 adapter，`WaitModel::enroll` 是候选模型，
  均不作接口别名。
- **Q3 = 窄 scope**：只覆盖 WaitEnroll 的 blocking 空队列 recv enroll 段，及
  `F04.ResultAck` 的 0x31 flags=2 非 stream 单槽 recv ACK 段；不宣称完整 F04-D2 / F04
  或 F02 park、F09 timer、F12 completion。排除项照两行 binding 文档。
- **Q4 = 接受 host/feature 证据门槛**：feature 开经 `Objects::receive` 的真实路径证据
  + feature 关原行为回归；不产生 R7 PASS，`verification_status` 仍 `NOT_RUN`、527 行仍
  `NOT_RUN`。真实 `Objects::receive` 路径证据仍是欠项。
- **Q5 = lead 记录**：F04 owner 在 owner 记录中签 Q1–Q4；按 §7 在最终树现算 sha、同步
  selection contract 的 symbol/binding；两行 BOUND 字段此前已落账，本轮不改字段。

**D2 — F04.CompletionPoll / F04.CancelWait：C4 裁决**

本轮**无** CompletionPoll/CancelWait 新 ABI：不新增 syscall 号、不改 0x31 flags、不扩
0x50 子协议；两行保持 `Proposed / UNBOUND`。Q1=确认（现有 19 syscall/flags/0x50 无
合法入口）；Q2=暂缓（不选 C1/C2/C3）；Q3=G1/F04 owner 冻结新合同；Q4=是（F02
ParkCommit/MakeRunnable、F09 TimerArm、F12 completion 真实 owner 握手与 G1 登记是前置）。
详见 `v040-f04-poll-cancel-round15-20261226.md` 顶部。

**上述裁决不改变** `verification_matrix` 527 行 `NOT_RUN`、ledger 89 行
`verification_status=NOT_RUN`（bound=2 / unbound=87）、设计 `Proposed`、
`runtime_status=NOT_RUN`、`formal_verdict=false` 与既有 BOUND 的 symbol/sha/source。
本轮未改设计、ledger、guard、Rust。

---

- 工作树：`/Volumes/MacData/CyxiaOS/v0.4.0`；分支 `work/v0.4.0-20261225`；
  HEAD `695dc371e8b98b13ff14e7531ee19feabd9ebafa`。
- 依据：`docs/implementation/r710-binding-readiness-20261225.md`（下称 readiness，
  2026-12-25 23:49 CST 快照），尤其 `:30-32`、`:348-382`。本包读于
  2026-12-26 00:05 CST。
- **执行前快照（00:05，已被后补取代）仍是 0 个可立即 BOUND**：ledger 89/89
  `UNBOUND`（`bound=0`），`verification_matrix` 527/527 `NOT_RUN`，设计为
  `Proposed`，`runtime_status=NOT_RUN`、`formal_verdict=false`。
- **本包没有改 `docs/design/**`、绑定台账、Rust 或测试，也没有提升任何门。**
  下文 A 是待 owner 签字的有条件建议，不是已发生状态。
- **时点：** 除“后补”外，正文 §0–§8（含 `bound=0`、§7 的旧测试名与断言）是
  2026-12-26 00:05 执行前快照；当前状态以后补与
  `v040-binding-audit-20261226.md` 为准。
- **后补（2026-12-26）：** 已按方案 A 执行窄绑定：`interface_catalog.csv` 的
  R2-ICD-015 `implementation_symbol=Objects::receive`、`actual_symbol=Objects::receive`、
  `binding=BOUND`；`r710_implementation_binding.csv` 对应行 BOUND（`verification_status`
  仍 NOT_RUN）；详见 `v040-f04-waitenroll-binding-20261225.md`。当前 ledger bound=1 /
  unbound=88；其余 88 个接口仍 UNBOUND。
- **后补（2026-12-26 default-enable slice）：** `v040-ipc-wait-bridge-trial` 已加入
  `kernel/Cargo.toml` 的 default（仅 `cyxia_startup_catalog` signed 构建实际编译；owner 可
  revert）；这与下文 Q1 的“feature 仍默认关”条件相反，Q1 原文保留为 00:05 快照。
  见 `v040-f04-wait-default-enable-20261226.md`。
- **后补（2026-12-26，F04.ResultAck 窄绑定后）：** 按 lead 本轮同规格窄 scope 指令，
  R2-ICD-018 `F04.ResultAck` 另记窄 BOUND（`Objects::receive`，0x31 flags=2 非 stream
  单槽 recv ACK）；ledger 现为 `bound=2 / unbound=87`，其余 87 个接口仍 UNBOUND。见
  `v040-f04-resultack-binding-20261226.md`。Q3 的“不连带绑定 ResultAck”保留为
  00:25 WaitEnroll scope 决定，本轮 scope 另记。
- **后补（2026-12-26，第14轮收口审计后）：** 最新 R-01..R-16 状态见
  `v040-current-state-index-20261226.md`，汇总见 `v040-r710-gap-closure-round14-20261226.md`。
  第14轮未新增 BOUND，ledger 仍 `bound=2 / unbound=87`；本包 Q1–Q4 的 owner 决定仍未完成。

> 路径缩写：`F04_ABI_IPC.md` = `docs/design/v0.4/r7.10/modules/F04_ABI_IPC.md`；
> `17_Common_Contracts.md`/`18_ICD.md` 同在 `docs/design/v0.4/r7.10/`；
> `signed_syscalls.rs`/`signed_resident.rs` 同在
> `kernel/src/arch/aarch64/production/`；`v040-f04-wait-wiring-20261225.md`
> 同在 `docs/implementation/`。

## 0. 推荐（先看这一行）

**选 R2-ICD-015 F04.WaitEnroll；推荐方案 A（窄绑定）：owner 接受默认关闭的
`v040-ipc-wait-bridge-trial` signed 路径作为唯一 BOUND 入口，
`implementation_symbol=Objects::receive`，先补真实 `Objects::receive` 路径证据
（feature 开/关各一），再改台账。它只是“实现绑定”，不是默认启用、不是运行
成功，也不是完整 F04。**

## 1. 为什么选它，而不是 F12 CPU slice

readiness 已给出全局结论“0 个可立即 BOUND”，并提名 WaitEnroll 为最小候选
（`:30-32`、`:348-382`）；我复核后同意。

- **它已有真实 signed 路径上的小钩子。** feature 开时，`Objects::receive` 在
  首次空队列 blocking recv 走 `RecvWaitBridge::enroll_blocking_recv` →
  `WaitModel::enroll`；不改 syscall 号、寄存器或 wire（`signed_syscalls.rs:313`、
  `:370`；`kernel/Cargo.toml:335`）。
- **范围最小。** 只涉及 F04 的一个等待登记子动作；现有 bridge/模型是一个 endpoint
  一个 receive slot、`RecvWaitBridge<1,1>` 的定长 1+1 槽，不需要新 syscall、
  新 ABI 字段或多维资源账（`crates/kernel-core/src/security/ipc_wait_bridge_v040.rs:108`）。
- **最接近的替代 F12 CPU slice 还不够近。** `Scheduler::admit` 虽是真实 signed
  caller（`kernel/src/arch/aarch64/production/signed_business.rs:1634`），但 window gate 只在 `unified-cpu-pool`
  下编译，`Scheduler::new_with_window_ledger` / `attach_window_ledger`
  （`crates/prototype/src/domains/tasks/scheduler/window_admission.rs:106,122`）
  没有 signed caller attach，所以 `crates/prototype/src/domains/tasks/scheduler.rs:1338` 的检查不会生效
  （readiness `:96-107`）。它还欠 D12 的单一权威、`C_W^lo`/`R_close`/父域与
  每核参数来源、对象与 proof 映射、feature 用途等决定（`:109-121`），牵连
  F01/F09 supply 与 F12 多维账。
- 其他最近候选均不具备这种最小条件：F13 缺受保护 revocation watermark 权威；
  F03/F05/F09 的最近入口没有候选接口所需的版本/证据/质量字段；F14/F15 没有
  production caller（readiness `:159-191`、`:193-320`）。

如果 owner 拒绝默认关闭 trial（下面 Q1），**没有可直接顶上的“即插即用”候选**：
F12 仍需先过 D12，F13 仍需先有 revocation 权威；不要为了“第一个 BOUND”绕过
这些决定。

## 2. 完整合同（决定 BOUND 所需的最小约束）

接口原文与机器字段（`docs/design/v0.4/r7.10/interface_catalog.csv:1,16`）：

- 输入→输出：**WaitRef、预期完成序号、绝对期限 → 已登记或已终态**；
  边界：**检查完成与发布等待有序**。
- `logical_input`：`wait:Ref;expected_seq:Gen;deadline:TimeRef`。
  `logical_output`：`wait:Ref;park_token:Optional<Ref>;state:Enum`。
  `direct_caller`：`Runtime/F02`；`mode=MUTATE`。
- 错误类：`INVALID_INPUT/DENIED/STALE/CONFLICT/UNSUPPORTED/CAPACITY/DEADLINE/PENDING/UNKNOWN`
  （按适用路径，数值 UNBOUND）。
- `concurrency_and_commit`：原键去重；唯一 owner 受理门；准备不可消费；门后
  UNKNOWN 保留。`terminal_retirement`：实际终态由 owner 证明；义务与 ACK 退休
  分离。`compatibility`：映射现有 ABI/owner 优先；关闭新生产者、清结旧义务后
  回退；真实符号/wire UNBOUND。
- 工作包 `R6-F04-D2`（M1）及 19 个 `mandatory_on_selected_case_semantics`
  都挂在 `interface_catalog.csv:16` 的 `r710_selection_contract` 上；接口 case
  为 `R2-ICD-015-N/E/C`（`interface_cases.csv:44-46`），全部 `NOT_RUN`。

规范性约束（不得用候选模型语义替换）：

- **两个状态机分开。** 等待终态只能由 F04 唯一选择；F02 唯一决定
  RUNNING/PARK_INTENT/PARKED/RUNNABLE/STOPPING；
  `WaitRecord` 持 `wait_ref/task_ref/binding_gen/wait_generation/expected_completion_seq/absolute_deadline/terminal_reason/delivery_ref`，
   F02 持 `WaitParkToken`（`17_Common_Contracts.md:26`）。
- **先登记再重查，不能丢完成。** 同一 F04 gate 内安装 ENROLLED 后用
  acquire 读 owner completion；若已完成/已过序号直接选终态，否则 owner 的
  sticky completion 在登记后负责释放等待；登记与通知至少一方见对方的握手，
  不能只是两组无关 release/acquire；F04 不持锁调用 F02
  （`F04_ABI_IPC.md:141-159`；`17_Common_Contracts.md:39`）。
- **终态/通知至多一次，真实入队至多一次，无等待持锁，旧代际不污染新绑定。**
  WaitEnroll 返回匹配的 park token；F04 保留通知，F02 在真实调度门消费
  （`F04_ABI_IPC.md:33,41`；`18_ICD.md:67`）。
- 其他必需输入：F02 park、F09 timer、F12 完成（`F04_ABI_IPC.md:175`；
  `interface_catalog.csv:16`）。无新 syscall 号；新增调用号或结构须走原 G1
  （`F04_ABI_IPC.md:221`）。

## 3. 已有候选 / feature 路径（当前树）

| 层 | 符号与路径 | 事实 |
|---|---|---|
| 候选模型 | `WaitModel::enroll` · `crates/kernel-core/src/security/ipc_wait_v040.rs:353`（输入/结果类型 `:116`、`:126`） | 有界等待模型；`WaitEnrollRequest` 含 wait_ref、endpoint_generation、expected_completion_seq、absolute_deadline |
| 候选登记 | `docs/implementation/r710_candidate_coverage.csv:16` | `CANDIDATE_UNBOUND`；candidate_symbols=`WaitModel::enroll;WaitEnrollRequest`；candidate_tests=`crates/kernel-core/tests/v040_ipc_wait.rs`；notes 自述无 native syscall/park/timer wiring、非 binding |
| 适配层 | `RecvWaitBridge::enroll_blocking_recv` · `crates/kernel-core/src/security/ipc_wait_bridge_v040.rs:162` | `(endpoint_generation, recv_seq)` → wait_ref；1+1 槽；timeout `:239`、complete `:269`；有 cancel/retire 包装但无 kernel caller |
| 开关 | `v040-ipc-wait-bridge-trial` · `kernel/Cargo.toml:335` | 空 feature，**默认关闭**、不属默认集合 |
| signed 入口 | `Objects::receive` · `kernel/src/arch/aarch64/production/signed_syscalls.rs:313` | `Route.wait` `:56`；初始化 `:116`；首次空队列 enroll `:370`；timeout `:387`；copyout+finish_copy 后 complete `:413`；ACK 后整桥重建 `:334`；retire/fence 重建 `:177` |
| 阻塞重试 | `signed_resident.rs:2065` | 仍为 `BLOCKED` → SVC PC 回退 → `EndTurn`；下一次调度 turn 重放，**不是** F02 park/notify |
| 现证据 | `docs/implementation/v040-f04-wait-wiring-20261225.md:83-88` | feature 开/关 `cargo check` 均 0；host 测试 5+16+10+4 passed；rustfmt 0；**无 native/QEMU/EL0**（`:76`） |
| 4 个 wire 测试 | `crates/kernel-core/tests/v040_ipc_wait_wiring.rs:39,118,176,205` | 直接构造 `DirectionalEndpoint` + `RecvWaitBridge<1,1>`；文件头 `:3-9` 明言不编译/不运行 kernel 接线 |

快照哈希（只作本包阅读坐标，最终树必须重算；工作树有并发写入）：
`signed_syscalls.rs` `8a52ab72…`，`ipc_wait_bridge_v040.rs` `ab19c04c…`，
`ipc_wait_v040.rs` `516f49d5…`，`v040_ipc_wait_wiring.rs` `543927fc…`，
`kernel/Cargo.toml` `bbaed176…`，`interface_catalog.csv` `2c84aa35…`，
`manifest.json` `c656aa8a…`，`r710_implementation_binding.csv` `d2fb037b…`。

## 4. 缺失证据（为什么现在不能写 BOUND）

1. **owner 未裁定**：trial 是否算 BOUND 路径、actual symbol、范围与状态/唤醒来
   源、最低证据门槛均无签字（readiness D04 `:143-157`）。
2. **没有真实路径证据**：现有 4 个 wire 测试只是 host 协议模型，不经过
   `Objects::receive`，不编译 kernel 接线；尚无 feature 打开时经
   `Objects::receive` 观测到 enroll/timeout/complete/ACK 的 host hook 或 native
   trace，也无 feature 关闭时原 BLOCKED 行为的独立回归（readiness `:361-373`）。
3. **没有运行证据**：无 QEMU/native/EL0；R2-ICD-015-N/E/C 及 19 个 mandatory
   case 全 `NOT_RUN`，527 行 verification 全 `NOT_RUN`；即使改
   `implementation_symbol`，`verification_status` 仍必须 `NOT_RUN`
   （readiness `:384-396`）。
4. **语义缺口**：没有 F02 park/notify 和返回给用户的 park_token，没有 F09
   deadline timer，没有 F12 完成接入；没有可见的 WaitEnroll 系统调用、
   `WaitModel::poll/cancel/acknowledge` 的 kernel caller；blocking 仍是调度器重放。
   ACK 后整桥重建会令 `wait_ref`/`wait_generation` 从 1 重起并丢 sticky
   completion，是默认启用前 blocker（`v040-f04-wait-wiring-20261225.md:59-78`）。
   另有 Enrolled 态改 deadline 返回 `Conflict`、`P-F04-02` 容量 UNBOUND
   （`F04_ABI_IPC.md:195`）等限制。
5. **没有最终 source sha 与冻结符号**：cat `implementation_symbol`、
   ledger `implementation_symbol`、`r710_selection_contract.actual_symbol` 均
   UNBOUND/null；source digest 必须在最终树重算。

建议的最低补证清单（host/feature 层，不冒充正式 R7）：feature 开时从
`Objects::receive` 路径覆盖“首次空队列只 enroll 一次 / 同 `(generation, recv_seq)`
同 deadline 复用一个 wait_generation / 消息先到不 enroll / Timeout 只退当前
wait 且不消耗 seq、credit / copyout 或 finish_copy 失败不 complete / 成功
finish_copy 才 complete / native ACK 后旧 wait 为 stale”；feature 关时原
BLOCKED 重试与 ABI 输出不变。具体边界取 readiness `:361-379`。

## 5. 请 owner 回答的 5 个问题（推荐答案已给）

| # | 需要裁定 | 推荐 |
|---|---|---|
| Q1 | 是否接受**默认关闭**的 `v040-ipc-wait-bridge-trial` signed `Objects::receive` blocking-empty 路径，作为 **F04.WaitEnroll 的唯一 BOUND 入口**（feature 仍默认关、runtime 仍 NOT_RUN、不是默认启用）？ | **接受（方案 A）**。否则保持 UNBOUND；不要默认启用或新造 ABI。 |
| Q2 | `implementation_symbol` 冻结为哪一层？ | **`Objects::receive`**，source=`kernel/src/arch/aarch64/production/signed_syscalls.rs`。`RecvWaitBridge::enroll_blocking_recv` 是内部 adapter，`WaitModel::enroll` 是候选模型，**不当作 WaitEnroll 的接口别名**。 |
| Q3 | 是否接受只把“blocking 空队列 recv 的 enroll 段”绑定给 WaitEnroll，并把第 4 节语义缺口写为明示限制（不冒充完整 F04-D2）？其中是否接受 ACK 重建会丢 sticky completion/重置 wait_ref、wait_generation？ | **接受窄 scope**，并只在 F04.WaitEnroll 这一行落账；不连带绑定 CompletionPoll/CancelWait/ResultAck。若完整 F02/F09 握手与 ABI 入口是 BOUND 必要条件，则选 B、保持 UNBOUND。 |
| Q4 | BOUND 的最低证据门槛是什么？ | **接受 host/feature 层**：feature 开经 `Objects::receive` 的真实路径证据 + feature 关原行为回归；不产生 R7 PASS，`verification_status` 仍 NOT_RUN、527 行仍 NOT_RUN。若必须等 QEMU/EL0 正式 case，则选 B。 |
| Q5 | 谁在何时按最终树重算 sha 并执行 §7 的字段变更？是否同步 `r710_selection_contract.actual_symbol/binding`？ | **由 F04 owner 在 owner 记录签 Q1–Q4；lead 记录**；批准后同一次变更按 §7 落盘，source_sha 在最终树现算；同步该 selection contract 的 symbol/binding 字段，不改语义合同与 `verification_*`/门。 |

回复可用一行：`Q1=A; Q2=Objects::receive; Q3=接受窄 scope; Q4=接受 host/feature;
Q5=批准并由 <owner> 于 <日期> 执行`。未回复前一律维持现状（UNBOUND）。

## 6. 可选方案与影响 / 风险

### 方案 A（推荐）：默认关闭 trial 的窄绑定

- **做什么**：owner 签 Q1–Q4；先补 §4 的真实 `Objects::receive` 路径证据与
  feature-off 回归，再按 §7 把这一行改为 BOUND，`implementation_symbol=Objects::receive`。
- **影响**：只多 1 行 BOUND（0→1），不动默认行为/feature/syscall/wire/寄存器，
  不改其他 88 行和任何 gate；给后续 F02/F09/F12 接线一个可复查的真实符号。
- **风险**：BOUND 一词可能被误读成“完整 WaitEnroll 已可用/已 PASS”，而实际
  只是默认关闭的实现锚点；ACK 重建丢 sticky completion 已知但未修；trial 在
  default 构建中不生效。**缓解**：ledger notes/evidence 写明窄 scope 与
  NOT_RUN；不启用 feature；不把 4 个 host wire 测试说成 kernel 路径证据；
  只在 Q1–Q4 都签字且补证落地后翻行；失败则回退该行字段。
- 本方案下仍**不**绑定 `CompletionPoll` / `CancelWait` / `ResultAck`，也不改
  `verification_matrix`。

### 方案 B（不推荐现在）：等完整 F04-D2 / 默认路径

- **做什么**：不接受默认关闭 trial 作为 BOUND 路径；要求先有 F02
  park/notify、F09 timer、可见 WaitEnroll/等待 ABI、park token 与完整终态/ACK
  退休语义（若需要新 syscall/结构还要 G1 冻结）。**现在不改 ledger / catalog
  / manifest，F04.WaitEnroll 继续 UNBOUND。**
- **影响 / 风险**：保持语义最严格，但本轮仍是 0 BOUND；工作量和跨 owner
  决定显著增多。若 owner 认为必须如此，则不要用 F12“替代开张”——F12 的
  D12 也尚未裁定（readiness `:109-121`）。

## 7. 若批准方案 A：精确文件 / 字段（本包不执行）

前置：Q1–Q4 签字且 §4 的真实路径补证已落地。否则任何一行都不要改。
以下是**建议批准后的最小一致改动**，不改接口输入输出/状态分解/验收门。

1. **绑定台账** `docs/implementation/r710_implementation_binding.csv:16`
   （`interface_id=R2-ICD-015`）：`binding_status` `UNBOUND→BOUND`；
   `implementation_symbol` `UNBOUND→Objects::receive`；
   `source_path` 空→`kernel/src/arch/aarch64/production/signed_syscalls.rs`；
   `source_sha256` 空→最终树该文件 sha256（当前快照 `8a52ab72…`，**须现算**）；
   `evidence` 空→非占位证据串（写 host wire tests 4、feature 开/关 check 与
   新增真实路径证据、`runtime NOT_RUN`；不得写 PASS）；
   `verification_status` **保持 `NOT_RUN`**；`notes` 写明窄 scope 与
   owner 决定。其他 88 行不动。
2. **接口目录** `docs/design/v0.4/r7.10/interface_catalog.csv:16`：
   `implementation_symbol` `UNBOUND→Objects::receive`；
   `r710_selection_contract.actual_symbol` `null→"Objects::receive"`；
   `r710_selection_contract.binding` `"UNBOUND"→"BOUND"`。
   **不改**该行 `freeze_status`、`logical_input/output`、`scope_kind`、
   `required_when`、`mandatory_on_selected_case_semantics`，也不改 `r78_*`/
   `r79_*` 历史列。`status` 的 `Proposed` 设计状态不变；若 owner 要消除同列
   `UNBOUND` 与 BOUND 并存的措辞不一致，可同次改为 `Proposed / BOUND`
   （可选，guard 不强制）；`freeze_status` 留 `UNBOUND`（合同冻结另案）。
3. **manifest 校验** `docs/design/v0.4/r7.10/manifest.json:278-282`：
   `files` 中 `path=="interface_catalog.csv"` 的
   `"sha256"`（当前 `2c84aa35…`）和 `"bytes"`（当前 `449472`）改为改后
   `interface_catalog.csv` 的实际值。此处没有 `SHA256SUMS` sidecar，也没有
   manifest 自引用 sha 字段；`counts` 行数不变，无需改。
4. **现状断言测试** `tests/host/test_r710_implementation_binding.py:141-197`：
   当前 `test_current_repository_ledger_is_complete_and_all_unbound` 断言
   `bound=0/unbound=89`、每一行 UNBOUND、`positive_design_claims==0`。BOUND 后
   必须改成 `bound=1/unbound=88`（该行 symbol=`Objects::receive`），并预期
   `positive_design_claims.catalog_implementation_symbol=1`；保留其余负向反例。
   不改变 guard 本体的判定逻辑。
5. **不做**：不改 `verification_matrix.csv` / `interface_cases.csv` 的任何
   `NOT_RUN`；不改 `implementation_map.csv` 的 R6-F04-D2 行（它同时含
   CancelWait/CompletionPoll，不能整体声称 BOUND）；不改 `docs/design` 的
   gate/判定器、`r710_schema.json`、`r710_static_evidence.json` 或 syscall 号。
6. **复验**：改完在该工作树跑 `python3 -B
   tools/verify_r710_implementation_binding.py`（预期
   `STATIC_BINDING_GUARD_PASS`、`bound=1/unbound=88`）、`python3 -B
   docs/design/v0.4/r7.10/verify_r710.py` 和
   `python3 -B -m unittest tests.host.test_r710_implementation_binding`；
   再加新增真实路径 evidence 的测试。guard 只是静态一致性，不是语义正确性
   或运行 PASS；此外不要改 `formal_verdict=false`。

## 8. 本轮可复查的静态事实

- `python3 -B tools/verify_r710_implementation_binding.py` → exit 0，
  `STATIC_BINDING_GUARD_PASS`，`interfaces=89 ledger=89 bound=0 unbound=89
  work_packages=60 verification_rows=527`；`runtime=NOT_RUN
  formal_verdict=false`。
- `python3 -B tools/verify_r710_candidate_coverage.py` → exit 0，
  `COVERAGE_ONLY_PASS`，`coverage=89 covered=89 no_model=0 tests_files=33`；
  覆盖不等于绑定。
- 逐字段读取 `interface_catalog.csv:16`：`status=Proposed / UNBOUND`，
  `implementation_symbol=UNBOUND`，`r710_selection_contract.actual_symbol=null`，
  `binding=UNBOUND`；ledger `R2-ICD-015` 整行 UNBOUND / NOT_RUN。
- 没有改 `docs/design` 或 ledger；本文不是 BOUND 记录，只是签字前材料。
