# A09-I10 统一 CPU 池验收/集成检查载体（PREPARATION_ONLY）

> **2026-12-19 A09 R2 W10 集成后追加说明：** 本文件保留 I10 当时“尚未新增 feature”的
> 原准备快照。集成候选现在已有默认关闭的 `unified-cpu-pool` feature；本轮追加的
> default-vs-feature 对照、分离测试命令和实测记录见
> `docs/implementation/a09-r2-w10-acceptance-harness-20261219.md`。
> `G1-IF-01` 仍 `NOT_READY`，8 个 gap 仍全部 `OPEN`；host 结果仍不是正式验收 PASS。

- 日期：2026-12-19
- 工作树：`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-a09-impl-10-acceptance-harness-20261219`
- 分支：`work/a09-impl-10-acceptance-harness-20261219`
- 起点：`fb6e0482db6916b4b799490afd7df9b0ede4b096`
- 性质：**PREPARATION_ONLY 验收/集成检查载体**。只新增 host 模型/静态 tripwire 与本说明；
  不改生产行为、不改 `docs/design` 或 `contracts/g1`、不改 manifest/正式门、不 commit。
- 正式状态（未改）：设计包 `Proposed`，G0 `REVIEW_PENDING`，G1 `NOT_READY`，G2/G3/G4-QEMU/G5-ARCH
  `NOT_RUN`；`G1-IF-01` 是 `g1_status: NOT_READY`、8 个 gap 全部 `OPEN`、`evidence: null`、
  `deployment_values_status: UNFROZEN`；`profile_candidate.json` 14/14 参数 `value: null` /
  `status: UNBOUND`。
- **实际 QEMU / 实体 A53、native signed resident / signed_business 的验收是 `UNKNOWN`（未运行）。**
  本文件里的 host 模型与静态检查不是任何运行验收 PASS，不是正式 TestRegistry 条目，不是 G1 通过。

## 0. 交付摘要

本轮只新增 3 个文件：

| 文件 | 作用 |
| --- | --- |
| `tests/host/test_a09_impl_10_unified_acceptance_harness.py` | 纯 Python host 端到端模型 + 18 个 `unittest` 测试：把 eligibility、唯一 owner / StopProof、1/2/4 CPU、CPU0 业务、空集/稀疏/代际耗尽与计费守恒放在同一个模型里。 |
| `tests/host/test_a09_impl_10_default_boundary_tripwire.py` | 静态 tripwire：只读源码/JSON，断言当前关键 CPU0/固定槽拒绝点仍在、G1-IF-01 仍是 8 个 gap 全部 `OPEN`、profile 仍 UNBOUND、默认构建未开启 unified CPU 池。 |
| `docs/implementation/a09-impl-10-acceptance-harness-20261219.md` | 本说明：覆盖矩阵、未满足证据汇总、边界与未运行项。 |

没有新增 `Cargo.toml` feature（包括没有新增 `unified-cpu-pool`）、没有新 syscall/cap/wire 字段、
没有生产调用者、没有默认路径变化。`kernel/Cargo.toml` 的 `default` 仍含 `v020-production` 且不含
`unified-cpu-pool`（tripwire 检查）。

## 1. 合同与准备材料映射

| 主题 | 读到的锚点 | I10 用法 |
| --- | --- | --- |
| 统一 CPU 池 / CPU0 普通 | `01_总体架构设计.md:31`、`:403`；`F02_CPU调度与进程管理.md:70` | `A=online∩healthy∩admitted`、`Eligible(t)=A∩affinity∩feature_compatible∩partition_allowed`；CPU ID 只是不透明定位符，CPU0 无特权、可不连续。 |
| StopProof / 超时不是停止 | `F02:72`、`:84`；`F12:36`、`F12:406` | `timeout`/`ack`/观测不是停止证明；迁移需要受保护证明、源关闭与唯一 owner_epoch 提交。 |
| 实际 CPU 计费 | `F02:88`、`:775`；`F12:382` | 只按实际 EXEC 区间一次归账；wall 等待/steal 分开；同一主体跨 CPU 相加；未知不当零。 |
| WP-03/WP-04 边界 | `04_实施阶段与开放事项.md:148-151` | 同批边界与验收清单参照 A09-07 准备文件；I10 不声称实现它们。 |
| 正式验收身份（均未运行） | `03_需求与验收追溯矩阵.md:771`（V302-IT02）、`:823`（A02）、`:825`（A04）、`:837`（E03）、`:852`（J01）、`:928`（SEC-P06） | 只用来说明仍属 NOT_RUN；I10 的 host 测试不是这些正式 ID 的 PASS。 |
| G1-IF-01 | `02_架构决策与接口契约.md:317`；`contracts/g1/freeze_register.json:515-606` | 8 个 gap 仍 OPEN；本文件 §5 汇总未满足证据。 |

相关 A09 准备材料（只读，不在本工作树改动）：

- A09-07：`work-a09-07-dispatch-integration-20261219/docs/implementation/a09-07-wp03-wp04-dispatch-integration-preparation-20261219.md`
  的 §2（硬边界盘点）、§5（同批清单）、§6（stop proof）、§8（1/2/4 CPU 验收清单）。
- A09-02（`work-a09-02-eligibility-model-20261219`）：`crates/kernel-core/src/security/unified_cpu.rs`
  的 typed eligibility 候选（`CpuId` 不透明、门序、Unknown/Draining/Suspect fail-closed、代际/版本）。
- A09-04（`work-a09-04-lifecycle-20261219`）：`tests/host/test_g1_if01_lifecycle_candidate.py` 的
  lifecycle / `owner_epoch` / StopProof 候选 host 模型。
- A09-06（`work-a09-06-vectors-oracle-20261219`）：`tools/g1_if01_cpu_qualification_oracle.py` 与 61 个
  preparation 向量（31 qualification + 16 owner trace + 14 billing）的覆盖标签与守恒判定。
- A09-05（`work-a09-05-budget-20261219`）：`finite_capacity` 准备文档对 14/14 UNBOUND 与
  `Cpu0BudgetLedger` 的审计。

I10 的 Python 模型**没有 import 这些未合入文件**，也不是它们的替代品或冻结版本。语义相近是为了
把共同不变量放在一个可运行的验收载体内；它不声明任何新字段/编码为冻结实现。

## 2. Host 模型检查的不变量

`tests/host/test_a09_impl_10_unified_acceptance_harness.py` 里的 `Model`/`Snapshot` 明确标注
`PREPARATION_ONLY`，只使用 synthetic 值（CPU id、generation、feature bit、partition、ns 均为
模型符号，不是 DeploymentProfile 值、不是冻结 wire 字段）。

1. **统一 eligibility**：`Snapshot.authorize` 的门序与 A09-02 候选一致（profile generation →
   CPU generation → lookup → online → health → admission → ISA → affinity → partition）；
   zero/stale/unknown/unclassified 全部 fail-closed；`eligible()` 只由交集决定。CPU0 与稀疏 id
   （7/19/40/…）走同一代码路径、同一套拒绝码；`Workload` 只能收窄，不能扩大 A 集。
2. **1/2/4 CPU**：`topology((0,))`、`topology((0,3))`、`topology((0,1,2,3))` 分别验证
   eligible 集合、并发 owner 与账单守恒；单 CPU 时 control 角色与 business 根同为普通任务，
   共享同一资格/派发路径（**host 顺序执行，不证明真实抢占/不饿死**）。
3. **空集**：全部 CPU draining/offline、空 affinity、空 partition、未知 CPU 均得到空 eligible；
   `select_cpu` 报 `NoEligibleCpu`；在已发布快照下 `dispatch` 不会发出 ticket。
4. **稀疏 id、代际与耗尽**：snapshot 构造拒绝 version/zero/duplicate；CPU generation stale 拒绝；
   owner_epoch 到达 `MAX_GENERATION` 时迁移提交拒绝（`GenerationExhausted`）且不改变 owner；
   `next_generation(MAX) == None`；已用 generation 不能重用；snapshot generation 到上限时
   `publish`/`add_cpu` 拒绝而不是回绕；关闭/退休代际重新 Online 需要新 generation。
5. **唯一 owner**：同一 object 同时至多一个 active ticket；同一 CPU 同时至多一个 active ticket
   （`CpuBusy`）；未关闭源/仍有 active ticket 时不能迁移（`DispatchStillActive`）；迁移只经
   `begin_transfer → reliable StopProof → commit_transfer`，一次提交只推进 1 个 owner_epoch；
   旧 owner_epoch/旧位置/旧 generation 不能再派发；proof 单次消费、旧绑定（boot/cpu/generation/
   object_generation/owner_epoch）拒绝。
6. **StopProof 不是 timeout/ACK**：只有 `STOP_PROOF_KINDS` 里的受保护证明可通过；
   `timeout`、`ack`、`offline_observation`、`draining_observation`、`suspect_observation`、
   `epoch_change` 均报 `StopProofNotReliable`，owner_epoch/位置/状态不变；`observe_non_stop`
   只记录观测，不改 owner。
7. **计费守恒**：每个 `Interval(cpu, start, end, phase)` 同 CPU 不允许正长度重叠；EXEC 区间按
   `end-start` 恰一次计入 ticket、单 CPU 与主体账本；跨 CPU 同主体相加并共享一个 synthetic
   上限（`SubjectBudgetExceeded` 在 `100+60>150` 时拒绝，不是每核一份额度）；WAIT/STEAL 记 wall
   事实但不计 CPU；`wall = EXEC+WAIT+STEAL`（模型内恒等式）；unknown 保留原 ticket、不当 0，
   只有迟到的可靠 EXEC 度量才能结清原 ticket；重复 settle、错 CPU、重叠 tick 均拒绝；迁移保留
   `consumed_ns` / `debt_ns` / `cycle_anchor_ns` / `object_generation`。
8. **元检查**：`REQUIRED_PREPARATION_FACETS` 把每个要求的 facet 映射到具体测试方法；若某个测试
   被删/改名，meta 测试失败。它是 preparation 清单，不是正式 TestRegistry。

## 3. 覆盖矩阵（全部 PREPARATION_ONLY，运行验收 UNKNOWN）

| 要求 facet | host 测试 | 证明了什么 / 不能证明什么 |
| --- | --- | --- |
| 统一 eligibility | `test_e01_*`、`test_e02_*`、`test_e05_*` | 模型交集/门序/拒绝码与 CPU0 普通性；不证明 native 观测来源与最终派发前重验。 |
| CPU0 业务 | `test_e02_*`、`test_t01_*`、`test_t02_*` | model 中 CPU0 可与另一 CPU 同时承载业务/控制任务，经同一判定；不证明 `signed_business::worker`/上下文/ASID/真实抢占。 |
| 1 CPU | `test_e01_*`、`test_t01_*` | 唯一合格 CPU（0 或 7）上两个对象同一路径顺序派发；不证明控制/恢复服务不饿死。 |
| 2 CPU | `test_e01_*`、`test_t02_*` | CPU0 业务 + 另一 CPU 控制并发 owner 与账单；不证明 SGI/唤醒/mailbox 消费。 |
| 4 CPU | `test_t03_*` | 4 个并发 owner、唯一 CPU owner、迁移后跨 CPU 累积守恒；不证明真实 SMP 抢占/IRQ/TLB/DMA。 |
| 空集 | `test_e03_*` | 全 draining/offline、空 affinity/partition → 空集且无 ticket；不证明 native 拒绝路径。 |
| 稀疏 id | `test_e02_*`、`test_e03_*` | id 7/19/40 同一资格/拒绝码；不证明冻结编码宽度/最大元素数。 |
| 代际耗尽 | `test_e04_*`、`test_b05_*` | zero/stale/duplicate、owner/profile/CPU generation 耗尽拒绝且不回绕；不证明 native 生成器。 |
| 唯一 owner | `test_o01_*`、`test_o04_*`、`test_t03_*` | 单 object / 单 CPU 单 owner，迁移只推一次 owner_epoch；不证明真实停止/发布线性化。 |
| 计费守恒 | `test_b01_*`、`test_b02_*`、`test_b03_*`、`test_b04_*` | EXEC 一次归账、跨 CPU 相加、WAIT/STEAL/UNKNOWN 分离、重复/错 CPU/重叠拒绝；不证明 PMU 实测。 |
| StopProof 非 timeout/ACK | `test_o02_*`、`test_o03_*` | 只有受保护证明能迁移，timeout/ACK/观测不变更 owner；不证明真实源 CPU 已停。 |

## 4. 静态 tripwire：当前关键拒绝点

`tests/host/test_a09_impl_10_default_boundary_tripwire.py` 只读以下源码/JSON，逐一断言当前固定
CPU0 / 固定槽边界仍在（6 组共 51 条源码 snippet + 3 个计数断言）；**缺任何一项对应测试就失败**。
合法 cutover 时必须在同一变更里更新本 inventory 与 G1-IF-01 证据，而不是删断言。

- **固定常量**：`cpu0_v0199.rs` 的 `ONLINE=0b1111`、`CONTROL_CPU=0`、`BUSINESS_MASK=0b1110`、
  `ALL_BUSINESS_COUNT=3`；`role_manifest_v0199.rs` 的 `CONTROL_MASK=1<<CONTROL_CPU`、
  `BUSINESS_MASK`、`REQUIRED_ONLINE_MASK=0b1111`、`ROLE_COUNT=8`；`signed_business.rs` 的
  `BUSINESS_CORES=3`。
- **CPU0 业务拒绝**：`cpu0_v0199::fixed_masks` 的全等掩码、`permits_business` 的 `cpu == 0 || cpu > 3`
  与 `BUSINESS_MASK` 限制、`validate_snapshot` 要求 CPU0 Business 为假；`process.rs`
  `authorize_business_core` 的 `if cpu == 0 → Unauthorized` 与对 `permits_business` 的委托。
- **角色/cap/发布授权仍绑 CPU0**：`role_manifest_v0199.rs` 的 `endpoint_holder`、`can_act_validated`、
  registration 的 `cpu != CONTROL_CPU` 条件、`online_mask == REQUIRED_ONLINE_MASK`、
  `entry.cpu_mask != CONTROL_MASK`；`cap_record_v3.rs` 的 `lookup` CPU0 条件与
  `.can_act(..., 0)`；`syscall.rs` 的 `can_publish_cpu0_v0199` CPU/mask 检查；
  `role_loader.rs` 的 lifecycle / retire / registration CPU0 检查（计数 `== 3`）。
- **resident 与账本 CPU0 独占**：`signed_resident.rs` 的 `assert_eq!(cpu::slot(), 0);`（计数 2）、
  `Cpu0BudgetLedger::new()` / `ledger: Cpu0BudgetLedger`、settlement 的 CPU0 Recovery 参数；
  `role_budget_v0199.rs` 的 `if cpu != CONTROL_CPU`（计数 10）、`LIMIT_NS=70_000_000`、
  `CLASS_LIMITS`、单 `active: Option<Turn>`、`Cpu0BudgetLedger` 类型。
- **固定业务槽 + settlement**：`signed_business.rs` 的 `on_signed_cpu(0)`、worker 槽断言
  `(1..=BUSINESS_CORES)`、`slot > BUSINESS_CORES` 唤醒拒绝、`backing(slot - 1)`、
  `ONLINE == REQUIRED_ONLINE`；`settlement.rs` 的 `CPUS=4`、`MAILBOXES[4]`、`recover` 的
  `registered_slot() != Some(0)`、`submit/take` 的 `registered_slot() != Some(slot)`、
  `apply` 里 `let finished_ns = now_ns();`；`settlement_finish.rs` 的 `let index = slot - 1;`。
- **scheduler 仍是旧布局**：`CpuLayout` 只有 `business_mask/healthy_mask/generation` 三字段，
  `permits` 只做掩码交；`relocate` 对 `initial.realtime.is_some()` 仍 `Unsupported`。
- **默认构建**：`kernel/Cargo.toml` 唯一 `default = [...]` 仍含 `"v020-production"` 且不含
  `unified-cpu-pool`。
- **G1 状态**：freeze register `design_status=Proposed`、正式 gates 为
  `G0 REVIEW_PENDING / G1 NOT_READY / G2,G3,G4-QEMU,G5-ARCH NOT_RUN`；G1-IF-01 owners F01/F02、
  `design_status=Proposed`、`g1_status=NOT_READY`、`deployment_values_status=UNFROZEN`、
  `deployment_values=null`；8 个 gap 的 kind 完全匹配且 `status=OPEN`、`evidence=null`；
  `profile_candidate.json` 14 个参数全 `value=null` / `status=UNBOUND`，profile id/sha 为 null。

对应失败测试名：`test_all_key_default_rejection_points_are_still_present`、
`test_cpu0_gate_counts_are_unchanged`、`test_g1_if01_is_still_not_ready_with_all_eight_gaps_open`、
`test_profile_candidate_still_has_no_usable_finite_values`、
`test_default_feature_set_does_not_enable_a_unified_pool`、
`test_preparation_document_exists_and_states_the_unmet_status`。

## 5. G1-IF-01 8 个 gap 未满足证据汇总（全部 OPEN，门未改）

`freeze_register.json:515` 起 G1-IF-01 仍是 `g1_status: NOT_READY`；下表 8 个 gap 的
`status` 全为 `OPEN`、`evidence` 全为 `null`。A09 准备材料只提供候选证据，**不满足 exit condition**
（所有者的精确版本化/带哈希规范、正反例、独立复核与绑定批准记录）。

| gap（register 行） | 现有候选证据（未冻结） | 仍未满足的要点（I10 不改变） |
| --- | --- | --- |
| `semantic_fields`（:549） | A09-02 eligibility 候选（`CpuId`/record/状态/代际）；A09-04 lifecycle 语义候选 | 未给出版本化+哈希规范与所有者批准；`CpuLayout` 仍有旧 `business_mask/healthy_mask/generation`；native 资格观测来源/最终派发前重验未冻结。I10 只是 host 模型。 |
| `authority`（:556） | 有 A09-03 / impl-03 / impl-04 等候选 lane 的草案（独立 worktree，未合入本树） | CPU ID 不授予权限的受保护规范/批准缺失；manifest/cap/syscall/process/role_loader 的 CPU0 条件仍在（tripwire 证明）。I10 不改这些。 |
| `lifecycle_and_linearization`（:563） | A09-04 lifecycle 候选文档+host 模型；A09-06 owner trace 向量；A09-07 清单 | 没有 native per-CPU 生命周期状态机、线性化点与可靠停止路径；`relocate` host-only 且拒绝 RT/in-flight。I10 `StopProof` 只是模型符号。 |
| `encoding_and_compatibility`（:570） | A09-01 semantic/encoding preparation 候选（独立 worktree，未冻结） | 未给出宽度/端序/对齐/最大元素数/版本/后端冻结；I10 不定义任何编码，只用 synthetic id。 |
| `finite_capacity`（:577） | A09-05 budget 准备文档（`Cpu0BudgetLedger` 审计、profile 字段建议） | 14/14 参数 `value=null/UNBOUND`；没有有限部署值、派生式校验、跨 CPU 单一预算权威。I10 的 150ns 等上限是模型常数，不是 profile 值。 |
| `positive_negative_vectors`（:584） | A09-06 61 个 preparation 向量（31 qualification + 16 owner trace + 14 billing），11 个 coverage label | 向量未被所有者批准/绑定版本哈希；不是正式 TestRegistry。I10 的 18 个 host 场景/9 个 facet 是检查载体，不是正式向量。 |
| `independent_oracle`（:591） | A09-06 自述为 preparation-only 的独立资格 oracle；I10 为 acceptance/integration carrier | 不是正式独立判定器/冻结 Verdict；host 模型不证明实体停止。I10 不声称 oracle 独立复核通过。 |
| `migration_and_retirement`（:598） | A09-04 转移/保留语义候选；A09-07 迁移顺序/同批清单/回滚 | 角色/能力/发布/上下文仍绑 CPU0 或固定槽；没有 native owner/owner_epoch/context/ASID 迁移，也没有降级时 desired/effective 与旧义务保留的真实路径。I10 仅模型检查迁移不重置消费并需要 StopProof。 |

结论不变：**G1-IF-01 的 8 个 gap 仍全部 OPEN，`evidence: null`；G1 仍 `NOT_READY`。**
本文件 §5 是未满足证据的导航，不是新证据写入寄存器，也没有把任何 gap 改为通过。

## 6. 边界、未运行项与回退

- 本次没有修改生产行为、没有新增默认开启的 feature、没有新增 syscall/cap/wire/ABI、没有修改
  `docs/design/` 或 `contracts/g1/`、没有 commit。`git status --short` 仅见 2 个新测试与 1 个
  新文档（未跟踪的新文件）；tracked diff 为空。
- **未运行（NOT_RUN / UNKNOWN）**：QEMU；实体 A53；native signed resident / signed_business 启动；
  1/2/4 CPU true SMP 抢占/迁移时序；CPU0 业务真路径；PMU 实际里程/计数；TLB/DMA/IRQ 可见性；
  共享服务同步；正式独立 oracle；任何正式 G1/G2/G3/G4-QEMU/G5-ARCH 门；全 workspace 构建；
  Chromium。host 测试结果不能提升其中任何一项。
- 若日后出现默认关闭的 `unified-cpu-pool` Cargo feature 候选：必须在独立、带门控的提交中做，
  并且默认 `default` 行为不变；本 I10 不添加它，tripwire 只在它进入 `default` 时失败。
- 若 tripwire 因边界被改动而失败：先停下，补齐同批（B1–B5）的代码、G1 证据与迁移计划，再更新
  tripwire；不得删测试/放宽断言来取得绿色。

## 7. 验证记录（本工作树实际运行）

验证命令与退出码见交付消息；下面记录本次最后运行的命令。

| 命令（在 worktree 根目录，经 `git cyx-run`） | 退出码 | 结果 |
| --- | --- | --- |
| `git cyx-run python3 -B -m unittest tests.host.test_a09_impl_10_unified_acceptance_harness -v` | 0 | Ran 18 tests，OK（host 模型；PREPARATION_ONLY） |
| `git cyx-run python3 -B -m unittest tests.host.test_a09_impl_10_default_boundary_tripwire -v` | 0 | Ran 6 tests，OK（静态边界/门状态盘点；不是验收 PASS） |
| `git cyx-run python3 -B -m unittest tests.host.test_a09_impl_10_unified_acceptance_harness tests.host.test_a09_impl_10_default_boundary_tripwire -v` | 0 | Ran 24 tests，OK |
| `git diff --check` | 0 | clean |
| `git status --short` | 0 | 仅新增 3 个未跟踪文件（2 tests + 本 doc） |

**未提交 commit。** 未修改其他 worktree、主检出 `/Users/robin/CyxiaOS-V0.30.3-Code`、设计正文、
`contracts/g1` 或任何门状态。
