# V0.4.0 / R7.10 缺口补齐 — 第五轮 8 路并行（2026-12-25）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，
HEAD `695dc371`。设计仍 Proposed / NOT_RUN。
**本轮全部是未接默认路径的候选纯模型；未提升门、未新增 syscall 号、无正式 case PASS。**

## 本轮 8 路

| 路 | 新增候选模型 | 关键入口（行） | 测试 |
|---|---|---|---:|
| F02 完成/放置 | `prototype::domains::tasks::compute_result_v040`：ParkToken/wait gen/park_commit/make_runnable 一次入队、ComputePlacement 只读候选、ComputeResultCommit CAS、cancel race、物理停止/delivery 独立 | `compute_result_v040.rs:147,351,399,466,643,1028,1073,1112` | 17 |
| F03 KV/驻留 | `prototype::domains::tasks::residency_v040`：KVVersion/AccessLease/ResidencyTicket、request/finalize CAS、版本化 buffer、AIBufferPrepare/Retire、能力 Unknown 不降级 | `residency_v040.rs:220,263,297,748,815,910,1147,1306` | 13 |
| F05 效果收据 | `ai_fs::effect_receipt`：EffectKey+digest、Prepared/Bound/Partial/Unknown/Done、证据分类、UNKNOWN 保留不重做、旧视口 Stale | `effect_receipt.rs:56,105,343,405,445,493,289` | 7 |
| F06 检查点计划 | `security::checkpoint_plan_v040`：CheckpointPrepare 只接受已闭合 cut、commit root CAS、RestorePlan 新授权、PowerCheckpointPlan 条件、abort 保留义务 | `checkpoint_plan_v040.rs:546,673,760,830,997` | 8 |
| F09 时间质量 | `v0302::time_quality_v040`：ClockDomain 有理 Hz、TimeQuality、同域 compare、deadline 误差区间、ClockReader、TimestampCorrelate 误差界/失效 | `time_quality_v040.rs:68,143,293,350,446,507` | 10 |
| F10 能耗提案 | `control_plane::energy_policy_v040`：PowerThermalRead sensor/质量、OptionalBudgetProposal 只允许 Optional、EdgePolicyProposal 建议、ModeRequest desired/committed/effective | `energy_policy_v040.rs:108,288,392,498,721` | 11 |
| F11 AI 观测 | `control_plane::ai_observation_v040`：ObservationRead 权限先判、AdviceSubmit、FindingSubmit 只复核、OutcomeRead Pending/Accepted/Applied/Rejected、capacity/epoch | `ai_observation_v040.rs:706,835,899,950,1019,1097` | 10 |
| F14 体验视图 | `security::edge_experience_v040`：scope/observability 分列、缺 probe NOT_MEASURABLE、单 token 无 TPOT/ITL、arrival/admitted/首有效/终态分离、样本门/qlatencies | `edge_experience_v040.rs:144,392,434,576,965,1026` | 14 |

## 验证

| 命令（cwd=/Volumes/MacData/CyxiaOS/v0.4.0） | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-kernel-core --test checkpoint_plan_v040 --test time_quality_v040 --test energy_policy_v040 --test ai_observation_v040 --test edge_experience_v040 --locked --offline` | 0 | 8/10/11/10/14 passed |
| `git cyx-run cargo test -p cyxia-prototype --test f02_compute_result_v040 --test residency_v040 --locked --offline` | 0 | 17 + 13 passed |
| `git cyx-run cargo test -p cyxia-ai-fs --test effect_receipt_v040 --locked --offline` | 0 | 7 passed |
| `git cyx-run cargo fmt --all -- --check` | 0 | 通过（已 fmt） |
| `git cyx-run cargo test --workspace --locked --offline` | 0 | 本轮合并后全量通过 |

## 仍未接入默认

- F02：compute_result_v040 未接 Scheduler/dispatcher、F12/F13/F04/F09/F08；`TerminalRef` 只是
  shape+wait 校验，不是认证 F04 事实；无真实并发 CAS。
- F03：无真实页表/TLB/cache/F08 设备/DMA 停止/F12/F13/F05 backing；不新增普通页 allocator 或数据面。
- F05：effect_receipt 证据为调用方自报，未验真实 durable/COMMIT/FLUSH；无 F12/F13/F06。
- F06：durable_receipt/evidence_ref 为不透明非零引用；未接 F05/F08/F12/F14 真 owner、无持久化。
- F09：无真实 timer/F01 时钟/F04 ABI/F09 owner；suspend/steal/漂移未建模。
- F10：authority/view 调用方提供，未做认证；sensor/校准/控制组未接；常量为模型界非冻结参数。
- F11：无真实认证/role 生命周期/epoch 推进；未接 RuleProfile/choice_policy/attachment/mode。
- F14：无真实 owner/probe/时钟误差/采样成本；无 per-source loss；scope 仅单 Selection。
- 全局：89 interface implementation_symbol 仍 UNBOUND；未运行 native/QEMU；未提升门。
