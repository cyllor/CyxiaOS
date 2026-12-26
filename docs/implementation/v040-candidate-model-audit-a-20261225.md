# V0.4.0 / R7.10 候选纯模型独立审计 A（F02/F03/F05/F06，2026-12-25）

- 工作树：`/Volumes/MacData/CyxiaOS/v0.4.0`
- 分支：`work/v0.4.0-20261225`，HEAD `695dc371`
- 设计状态：Proposed / independent review pending；runtime `NOT_RUN`。本轮未改
  `docs/design/**`，未提升任何门，未新增 syscall/ABI，未接默认路径。
- 审计方式：逐个通读模型、内置测试与集成测试；围绕代际/旧句柄、UNKNOWN、
  expected CAS、容量满原子性、重复完成、断言有效性做对抗性走查；并核对
  模型到默认路径的调用引用。

## 审计范围

| 范围 | 模型 | 对应候选测试 | 结论 |
|---|---|---|---:|
| F02 Agent/Graph | `crates/prototype/src/domains/tasks/agent_graph_v040.rs` | `crates/prototype/tests/f02_agent_graph_v040.rs`（5） | 未发现确认问题 |
| F02 Park/Placement/Result | `crates/prototype/src/domains/tasks/compute_result_v040.rs` | `crates/prototype/tests/f02_compute_result_v040.rs`（18） | **1 个确认问题，已修（A-01）** |
| F03 冷匿名回填 | `crates/prototype/src/domains/tasks/memory_cold.rs` | `crates/prototype/tests/f03_cold_refill_v040.rs`（11） | 未发现确认问题 |
| F03 KV 驻留/租约/buffer | `crates/prototype/src/domains/tasks/residency_v040.rs` | `crates/prototype/tests/residency_v040.rs`（13） | 未发现确认问题 |
| F03 共享只读 memory.rs（仅本次共享只读增量） | `crates/prototype/src/domains/tasks/memory.rs` | `crates/prototype/tests/f03_shared_memory_model.rs`（3） | 未发现确认问题 |
| F05 输出对象 | `crates/ai-fs/src/output_object.rs` | 内置 `#[cfg(test)]`（7） | 未发现确认问题 |
| F05 workspace root | `crates/ai-fs/src/workspace.rs` | `crates/ai-fs/tests/workspace_v040.rs`（11） | 未发现确认问题 |
| F05 model cache | `crates/ai-fs/src/model_cache.rs` | `crates/ai-fs/tests/model_cache_v040.rs`（10） | 未发现确认问题 |
| F05 effect receipt | `crates/ai-fs/src/effect_receipt.rs` | `crates/ai-fs/tests/effect_receipt_v040.rs`（7） | 未发现确认问题 |
| F06 cut/replay | `crates/kernel-core/src/security/checkpoint_cut_v040.rs` | `crates/kernel-core/tests/checkpoint_cut_v040.rs`（10） | 未发现确认问题 |
| F06 checkpoint plan | `crates/kernel-core/src/security/checkpoint_plan_v040.rs` | `crates/kernel-core/tests/checkpoint_plan_v040.rs`（8） | 未发现确认问题 |

覆盖要点：

- 代际 / 旧句柄：agent 槽位退役后 `last_generation+1`；binding generation 每任务
  单调 `next_binding_generation`；graph ticket serial 单调；park wait generation /
  park epoch 单调；冷回填 read epoch；residency 的 version generation、lease
  generation 与 map generation；workspace/root/snapshot id 与 epoch；output
  object generation；cache version id / build / reader generation；receipt id /
  state / view generation；checkpoint id/root generation。逐项检查了旧 token 在
  新代后是否 `Stale`/`NotFound`，以及是否可能被新代记录覆盖。
- UNKNOWN：`CommitValue::Unknown` 不入终态、不消耗 CAS；`HoldUnknown` 保留页、
  lease、proof 缺失时不释放；`effect_receipt` 的 `Unknown` 仅在收到真实
  completion 证据后才可离开 `Unknown`（且必须 kind/代际匹配），并把该 receipt
  保留在 pending 容量中；`CutObligation` 在 cut/commit/abort/restore/power plan
  中逐项保留，replay 只允许 `reconcile_unknown`。
- expected CAS：`commit_result`/`cancel_result` 的 `expected_result_version`、
  `publish_graph` 的 `expected_version`、`change_binding` 的 `expected`、
  `residency_request` 的 `expected_generation`、`ResidencyFinalize` 的
  `expected_version`、`ai_buffer_prepare` 的 `expected_map_generation`、
  `workspace::commit` 的 `expected_root`、`CheckpointCoordinator::commit` 的
  `next_generation` / root CAS、`ReplayManifest::new` 的 `current_cut_epoch`。
- 容量满原子性：拒绝路径均在单一状态变更前完成全部检查（含 `apply_delta` 在
  副本上执行、buffer/lease/ticket 槽位先判空）；未发现“先扣费/先占槽后报
  Capacity”的可达路径。
- 重复完成：`commit_result`/`cancel_result` 共享同一终态槽；后到者只能得到
  `AlreadyTerminal`；`residency_finalize` 幂等返回同一 lease；workspace 按
  `(workspace,effect_key)` 复用 receipt；output object 同父代同内容幂等、异内容
  `SealConflict`；model cache 同 key 同 digest 幂等；effect receipt 终态字段粘性。
- 断言有效性：逐测试核对是否断言状态/计数变化而非仅构造值；未发现同义反复的
  新断言。共享只读模型的断言验证了后端 map 数、单次计费、旧 alias Stale 与
  buffered unmap 拒绝。
- 未误接：对 11 个模型文件的关键类型/入口（`AgentGraphModel`、`ComputeResultModel`、
  `ParkModel`、`ColdRefill`、`ResidencyModel`、`OutputObjects`、
  `EffectReceiptStore`、`ModelCache`、`WorkspaceStore`、`CheckpointCoordinator`、
  `CutCollector`、`ReplayManifest`、`publish_shared_read_only` 等）做全仓库
  `grep`（排除 `tests/` 与各自定义文件）结果为 **0** 个非测试调用方；各模块只
  作为库 `pub mod` 存在，默认 `Scheduler`/dispatcher/syscall/资源账本未引用。

## 发现与已修问题

### A-01（已修，模型内高优先级）更高 node generation 可擦除已提交终态并重复释放依赖

- 位置（修前）：`crates/prototype/src/domains/tasks/compute_result_v040.rs`
  `ComputeResultModel::admit_node` 在 `node_generation > record.node_generation`
  时直接写入一个全新的 `ComputeNodeRecord`，把 `terminal`、`result_version`、
  `dependency_notifications`、`physical_stop`、`delivered` 全部清零；旧 ticket
  变 `Stale` 并不能保住已发生的结果事实。
- 复现路径：`admit_node(NODE, 1)` → `commit_result(..., 0, Success)`（终态
  Success、result_version=1、dependency_notifications=1）→ `admit_node(NODE, 2)`
  后 `node_view` 又显示 `terminal=None, result_version=0, dependency_notifications=0`
  → 再 `commit_result(..., 0, Success)` 得到第二个 `Committed`，依赖通知计数再次
  从 0 变 1。即同一逻辑节点能两次“获胜/释放依赖”，并且 `record_physical_stop` /
  `record_delivery` 的事实也被无声抹去。
- 设计冲突：F02 要求每个逻辑节点在同一实际门只有一个终态、终态提交只发布一次
  依赖通知（`docs/design/v0.4/r7.10/modules/F02_Execution_Scheduler.md:93,107`，
  “旧已受理 revision 保持原任务与义务，新 revision 不能覆盖旧节点” 同文 :223）；
  验收 `R7-F02-D3-T02-SECOND-WINNER` 要求 “A remains winner; B never disclosed;
  own retirement accounted”（`cross_module_cases.csv:294`）。修前的模块不变式
  文字还把 “a newer admission generation resets the one terminal slot” 当作
  预期语义；现有 `old_node_generation_ticket_is_stale_after_re_admission` 只覆盖
  空槽重入（没有先提交终态），因此漏过了这条路径。
- 修复：`admit_node` 只允许更高 generation 替换**未使用**的记录（无 terminal、
  无 result_version、无 dependency_notifications、无 physical_stop、无 delivered）；
  只要存在任一旧代事实就返回新增的 `ComputeResultError::Conflict` 且状态不变。
  “未使用记录可被新代替换、旧 ticket 变 `Stale`” 的行为保留。
  更新了模块头不变式与 `admit_node` 文档。
- 改动文件/行：
  - `crates/prototype/src/domains/tasks/compute_result_v040.rs:63-68, 876-880,
    927-934, 958-968`（文档 + `Conflict` 变体 + guard）。
  - `crates/prototype/tests/f02_compute_result_v040.rs:649-704` 新增回归
    `newer_generation_cannot_erase_a_winner_or_double_notify_its_dependency`：
    Success 终态 + stop + delivery 后升代被拒；原 winner、result_version、
    dependency_notifications 全不变；`commit_result` 旧版本仍得到
    `AlreadyTerminal`；cancel 终态与仅有 stop fact 的节点同样受保护。
- 回归保护：该测试在修复前会失败（第 2 代 admission 返回 Ok 并把计数清零），
  修复后通过。下表 prototype 候选关联命令的 18 tests 中新增的正是该用例
  （其余 17 个不变）。

## 验证命令与退出码

工作目录 `/Volumes/MacData/CyxiaOS/v0.4.0`，均经 `git cyx-run` 执行；下表退出码为
A-01 修复后的实测结果。

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-prototype --test f02_compute_result_v040 --locked --offline` | 0 | 18 passed（新增 1） |
| `git cyx-run cargo test -p cyxia-prototype --test f02_agent_graph_v040 --test f02_compute_result_v040 --test residency_v040 --test f03_cold_refill_v040 --test f03_shared_memory_model --locked --offline` | 0 | 5 + 18 + 13 + 11 + 3 passed |
| `git cyx-run cargo test -p cyxia-ai-fs --test effect_receipt_v040 --test model_cache_v040 --test workspace_v040 --locked --offline` | 0 | 7 + 10 + 11 passed |
| `git cyx-run cargo test -p cyxia-ai-fs --lib --locked --offline` | 0 | 42 passed（含 output_object 内置 7） |
| `git cyx-run cargo test -p cyxia-kernel-core --test checkpoint_cut_v040 --test checkpoint_plan_v040 --locked --offline` | 0 | 10 + 8 passed |
| `git cyx-run cargo test -p cyxia-prototype --lib --locked --offline` | 0 | 55 passed |
| `git cyx-run cargo test -p cyxia-kernel-core --lib --locked --offline` | 0 | 1023 passed |
| `git cyx-run cargo fmt --all -- --check` | 1 | 失败点只在并行 agent 正在修改的 `device_submit_v040.rs`、`v0302/budget.rs`、`resource_bundle_v040.rs`、`tests/resource_bundle_v040.rs`；本次改动的两个文件已用 `rustfmt --edition 2024` 格式化且不在 diff 列表内 |

未运行：QEMU / AArch64 原生 / 真实 EL0。未产生任何 `R7-*` 正式 case 的 PASS。

## 已声明边界（不是本轮确认缺陷，未修）

各模型文档已明确标出、仍属候选模型“非默认路径”边界的限制，逐项不阻断本轮
安全不变量，但接线前必须补：`effect_receipt` 的 receipt 不回收且 `advance_view`
后旧记录仍占容量；`residency_v040` 的 `AIBufferRetire` 后记录仍占槽；`memory_cold`
的 waiter 终态表项不回收；`agent_graph_v040` 的 detached binding 记录无回收入口；
`workspace` 的 effect receipt 不回收；`model_cache` 旧 build/reader 代条目仅显式
evict。上述均为文档已承认的固定容量模型边界（fail-closed），本轮没有把它们
扩成新的“已修复”结论，也没有声称生产实现/持久化已具备。

## 待确认观察（未修，供 owner 解释）

- `agent_graph_v040::admit_graph` 对同一 `(graph, graph_version)` 可以连续
  mint 多个 pending ticket（测试 `graph_admit_is_bounded_acyclic_and_node_refs_are_checked`
  明确把它称作 “Two candidates compete for revision 2”，先 publish 者获胜、其余
  被 supersede）。这与 `interface_cases.csv:19`（R2-ICD-006-C）的
  “同键同摘要至多一次真实受理”是否存在解释冲突，取决于 “GraphAdmit 的 ticket
  是否算真实受理”。本轮没有把它当作确认缺陷，也未改这一行为；建议由 F02 owner
  在接线前裁定（若 “同键” 指 graph+version，则应改为同键返回既有 ticket 或拒绝
  第二次 admission）。
