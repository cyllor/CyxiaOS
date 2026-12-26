# V0.4.0 / R7.10：candidate coverage → implementation binding 就绪度（M1 CPU-only 闭环）

- 工作树：`/Volumes/MacData/CyxiaOS/v0.4.0`；分支 `work/v0.4.0-20261225`；
  HEAD `695dc371e8b98b13ff14e7531ee19feabd9ebafa`。
- 快照：2026-12-25 23:49 CST。工作树在本任务进行期间有并行写入（尤其 23:42–23:48
  落进来的 F12 window admission、F04 wait bridge trial、F13 current-row bridge
  trial 及其 `v040-{f04-wait,f13-gate}-wiring` 文档）；本报告按该快照判断。
  未改 `docs/design/**`、绑定台账、候选覆盖 CSV、
  Rust 源码或测试；只新增本报告。
- 设计状态仍为 Proposed / independent review pending；runtime `NOT_RUN`，
  `formal_verdict=false`。
- **后补（2026-12-26 00:xx）：** 本报告在 23:49 快照之后，F04 trial 的 ACK 阻塞已由
  `v040-f04-wait-ack-retire-20261225.md` 修复（改为 `acknowledge_and_retire`
  按 completion 退休、不再重建桥）；文中“ACK 后重建桥/未调 acknowledge”的文字
  仅保留为当时快照，当前实现见该文档与 `ipc_wait_bridge_v040::acknowledge_and_retire`。
  其余 readiness 判断（0 个可立即 BOUND）仍按其快照条件成立。
- **后补（2026-12-26，WaitEnroll 窄绑定后）：** ledger 现为 `bound=1 / unbound=88`
  （R2-ICD-015 F04.WaitEnroll → `Objects::receive`，见
  `v040-f04-waitenroll-binding-20261225.md`、`v040-r710-gap-closure-round10-20261225.md`）。
  本文的 `bound=0 / unbound=89` 与“0 个可立即 BOUND”只代表 23:49 快照；其余 88 个
  接口仍 UNBOUND，`verification_status` 仍 NOT_RUN，设计仍 Proposed、runtime NOT_RUN。
- **后补（2026-12-26，F04.ResultAck 窄绑定后）：** ledger 现为 `bound=2 / unbound=87`
  （另 R2-ICD-018 F04.ResultAck → `Objects::receive`，只限 0x31 flags=2 非 stream 单槽
  recv ACK，见 `v040-f04-resultack-binding-20261226.md`）；其余 87 个接口仍 UNBOUND，
  `verification_status` 仍 NOT_RUN，设计仍 Proposed、runtime NOT_RUN。上一个后补中的
  `bound=1 / unbound=88` 与“其余 88”是 WaitEnroll 时点。
- **后补（2026-12-26，第14轮收口审计后）：** 第14轮 8 路审计与最终树合并验证已落盘；
  最新 R-01..R-16 状态与链接见 `v040-current-state-index-20261226.md`，汇总见
  `v040-r710-gap-closure-round14-20261226.md`。本轮未新增 BOUND，ledger 仍
  `bound=2 / unbound=87`；设计仍 Proposed、runtime NOT_RUN、formal_verdict=false。
  本文正文数字保持 2026-12-25 23:49 快照。

## 结论

- **0 个可立即 BOUND。** 本次覆盖的 45 个 M1 优先接口（F12、F04、F13、F03、F05、
  F09、F14、F15）没有任何一个现在能只改台账的
  `implementation_symbol` / `source_sha256` / `evidence` 就诚实地设为 BOUND；
  89 行 ledger 也仍应是 `bound=0 / unbound=89`。
- 候选覆盖 89/89（`COVERAGE_ONLY_PASS`，`covered=89 / no_model=0`）只证明“每个
  interface 有一个可定位的未接线模型”。它不是实现，更不是运行证据。
- 45/45 的设计机器合同仍是 `r710_selection_contract.actual_symbol=null`、
  `binding=UNBOUND`、`r78_actual_entry` 以 `UNBOUND` 开头、
  `implementation_symbol=UNBOUND`；没有 owner 冻结的真实符号。
- 当前树新出现 3 条 **默认关闭** 的候选钩子，但都未成为 owner 接受的生产入口：
  F12 `unified-cpu-pool` 的 `Scheduler::new_with_window_ledger`（无 signed caller
  调用 attach）；F04 `v040-ipc-wait-bridge-trial` 的 `RecvWaitBridge`（只覆盖
  enroll/complete/timeout/ACK 重置的一小段，仍无 poll/cancel/park/notice/timer）；F13
  `v040-cap-validate-bridge-trial` 的 current-row 读取（无默认 gate caller
  且没有 revocation watermark 权威）。这些不改变“现在不可 BOUND”的结论。
- **最小可 BOUND 候选（下一项，不是现在）：`R2-ICD-015 F04.WaitEnroll`**。
  它已有真实 kernel 代码里的默认关闭特性钩子；补齐 owner 符号裁定与列出的
  host/feature-build 证据后，最有可能成为下一行 BOUND。详见后文。

## 就绪度总表（按 M1 优先级）

缩写：`KC` = `crates/kernel-core/src`；`KP` = `crates/prototype/src/domains`；
`AF` = `crates/ai-fs/src`；`SA` = `kernel/src/arch/aarch64/production`；
`SB` = `SA/signed_business`。表中“真实生产 entry-file:line”是当前树里**最接近
该接口 owner 的实际入口/调用点**（“→”表示调用或落点），不等于该候选已实现该
接口；`—` 表示没有对应生产入口。“缺口/决定”指向后文的 G/D 段。

| 接口 | 候选模型 · 入口符号 | 真实生产 entry-file:line（最近落点） | BOUND? | 缺口/决定 |
|---|---|---|---|---:|
| R2-ICD-048 F12.Reserve | `KC/v0302/budget/window_ledger.rs` · `WindowLedger::admit` | `SA/signed_business.rs:1634` → `KP/tasks/scheduler.rs:1239` | 否 | G12/D12 |
| R2-ICD-049 F12.BindAdmission | `KC/v0302/budget/resource_bundle_v040.rs` · `BundleLedger::bind_admission` | `KP/tasks/scheduler.rs:1239/1245`（仅 CPU thread admission；无 grant/object 绑定） | 否 | G12/D12 |
| R2-ICD-050 F12.Delegate | `KC/v0302/budget/resource_bundle_v040.rs` · `DelegateLedger::delegate` | `KP/tasks/scheduler/profile.rs:208` → `SA/signed_business.rs:622`（只设 parent 总额） | 否 | G12/D12 |
| R2-ICD-051 F12.Settle | `KC/v0302/budget/window_ledger.rs` · `WindowLedger::settle/consume/complete` | `SB/settlement.rs:394` → `KP/tasks/scheduler.rs:2009` | 否 | G12/D12 |
| R2-ICD-052 F12.PressureView | `KC/v0302/budget/resource_bundle_v040.rs` · `BundleLedger::pressure_view` | `SA/signed_control/native/observation.rs:212` → `KP/tasks/scheduler.rs:2564`；`KP/tasks/scheduler.rs:974` | 否 | G12/D12 |
| R2-ICD-069 F12.BundlePrepare | `KC/v0302/budget/resource_bundle_v040.rs` · `BundleLedger::prepare` | `SB/task_services/native_runtime.rs:1502` → `KP/tasks/scheduler.rs:1228`（单维 CPU） | 否 | G12/D12 |
| R2-ICD-070 F12.BundleFinalize | `KC/v0302/budget/resource_bundle_v040.rs` · `BundleLedger::finalize` | `SB/settlement.rs:394` → `KP/tasks/scheduler.rs:2009` | 否 | G12/D12 |
| R2-ICD-014 F04.SubmitAsync | `KC/security/submit_async_v040.rs` · `SubmitAsyncModel::submit` | `SA/signed_syscalls.rs:284` → `KC/security/ipc_receive_v3.rs:278`（同步 send only） | 否 | G04/D04 |
| R2-ICD-015 F04.WaitEnroll | `KC/security/ipc_wait_v040.rs` · `WaitModel::enroll` | `SA/signed_syscalls.rs:313`；trial `:370` → `KC/security/ipc_wait_bridge_v040.rs:162`；`SA/signed_resident.rs:2065` | 否 | G04/D04 |
| R2-ICD-016 F04.CompletionPoll | `KC/security/ipc_wait_v040.rs` · `WaitModel::poll` | `KC/security/ipc_receive_v3.rs:311/413`（同步接收路径；无 poll） | 否 | G04/D04 |
| R2-ICD-017 F04.CancelWait | `KC/security/ipc_wait_v040.rs` · `WaitModel::cancel` | —（只有 `KC/security/ipc_receive_v3.rs:480` `fence`，不是 wait cancel） | 否 | G04/D04 |
| R2-ICD-018 F04.ResultAck | `KC/security/ipc_wait_v040.rs` · `WaitModel::acknowledge` | `SA/signed_syscalls.rs:313` ACK 分支 → `KC/security/ipc_receive_v3.rs:453`；trial 在 `:334` 重建桥，未调 `acknowledge` | 否 | G04/D04 |
| R3-ICD-005 F04.BufferTransfer | `KC/security/buffer_transfer_v040.rs` · `TransferModel::submit` | —（无 F04 跨域/版本化 buffer transfer 入口） | 否 | G04/D04 |
| R2-ICD-053 F13.CapabilityValidate | `KC/security/cap_validate_bridge_v040.rs` · `StaticRootCandidateGate::validate/admit` | `SA/signed_syscalls.rs:134/145/187`、`SA/signed_control.rs:76`（粗粒度现有门；不是 bridge） | 否 | G13/D13 |
| R2-ICD-054 F13.DelegateAttenuated | `KC/security/cap_family_v1.rs` · `delegate` | —（无 F13 能力委托生产入口；内存 table_budget 的 delegate 不属 F13） | 否 | G13/D13 |
| R2-ICD-055 F13.AuthorizeCreation | `KC/security/cap_creation_audit_v1.rs` · `authorize_creation` | —（无 production caller） | 否 | G13/D13 |
| R2-ICD-056 F13.Revoke | `KC/security/cap_family_v1.rs` · `RootRevocation::revoke` | `SA/signed_syscalls.rs:242` `RevokeCap`（只撤销 task-query 能力） | 否 | G13/D13 |
| R2-ICD-057 F13.AuditProjection | `KC/security/cap_creation_audit_v1.rs` · `audit_projection` | `SA/signed_control.rs:679` `audit`（已有审计路径，不是该候选投影） | 否 | G13/D13 |
| R2-ICD-010 F03.MemoryDescribe | `KP/tasks/residency_v040.rs` · `ResidencyModel::memory_describe` | —（附近 `SA/signed_syscalls.rs:236` QueryTask 只返回 task 行，不是内存描述） | 否 | G03/D03 |
| R2-ICD-011 F03.ResidencyRequest | `KP/tasks/residency_v040.rs` · `ResidencyModel::residency_request` | `SB/task_services.rs:1136` → `SB/task_vm.rs:1715`（ReserveVm） | 否 | G03/D03 |
| R2-ICD-012 F03.MapSharedReadOnly | `KP/tasks/memory.rs` · `Memory::publish/map_shared_read_only` | `SB/task_services.rs:1139` → `SB/task_vm.rs:1842`（MapOwned） | 否 | G03/D03 |
| R2-ICD-013 F03.ReclaimRequest | `KP/tasks/reclaim_v040.rs` · `ReclaimModel::reclaim` | `SB/task_vm.rs:1165` `reclaim`（帧回收，不是压力域请求） | 否 | G03/D03 |
| R2-ICD-073 F03.ResidencyFinalize | `KP/tasks/residency_v040.rs` · `ResidencyModel::residency_finalize` | —（最近 `SB/task_vm.rs:1842`；无 residency 路径） | 否 | G03/D03 |
| R3-ICD-003 F03.AIBufferPrepare | `KP/tasks/residency_v040.rs` · `ResidencyModel::ai_buffer_prepare` | —（最近 `SB/task_vm.rs:1842`；无 F08 证据） | 否 | G03/D03 |
| R3-ICD-004 F03.AIBufferRetire | `KP/tasks/residency_v040.rs` · `ResidencyModel::ai_buffer_retire` | `SB/task_vm.rs:1964` `unmap_owned`（普通 unmap） | 否 | G03/D03 |
| R2-ICD-019 F05.WorkspaceFork | `AF/workspace.rs` · `WorkspaceStore::fork` | — | 否 | G05/D05 |
| R2-ICD-020 F05.OutputSeal | `AF/output_object.rs` · `OutputObjects::seal` | —（最近 `KC/security/file_service_v4/transactions.rs:317` bind_stream） | 否 | G05/D05 |
| R2-ICD-021 F05.OutputReadRange | `AF/output_object.rs` · `OutputObjects::read_range` | `SA/file_read.rs:173` `dispatch`（普通文件读，非版本化输出对象） | 否 | G05/D05 |
| R2-ICD-022 F05.WorkspaceCommit | `AF/workspace.rs` · `WorkspaceStore::commit` | `KC/security/file_service_v4/transactions.rs:317/374`（stream bind / ACK） | 否 | G05/D05 |
| R2-ICD-023 F05.ReceiptQuery | `AF/effect_receipt.rs` · `EffectReceiptStore::query` | `SA/file_receipt.rs:129` → `KC/security/file_receipt_query_v4.rs:184`（文件 receipt query） | 否 | G05/D05 |
| R2-ICD-072 F05.EffectReceiptBind | `AF/effect_receipt.rs` · `EffectReceiptStore::bind` | `KC/security/file_service_v4/transactions.rs:317` `bind_stream` | 否 | G05/D05 |
| R3-ICD-006 F05.ModelCacheLookup | `AF/model_cache.rs` · `ModelCache::lookup` | — | 否 | G05/D05 |
| R3-ICD-007 F05.ModelCachePublish | `AF/model_cache.rs` · `ModelCache::publish` | — | 否 | G05/D05 |
| R2-ICD-037 F09.TimeRead | `KC/v0302/time_quality_v040.rs` · `ClockReader::read_ns` | `SA/role_loader.rs:115` `read_clock_v3`；`:111` `now_ns` | 否 | G09/D09 |
| R2-ICD-038 F09.TimerArm | `KP/platform/timer.rs` · `Timers::arm` | `SB/task_services/parallel.rs:493` `timer::arm`（每 turn deadline only） | 否 | G09/D09 |
| R2-ICD-039 F09.TimerCancelClose | `KP/platform/timer.rs` · `Timers::cancel/close/complete_fire` | —（仅 `SB/task_services/parallel.rs:495` `cpu::disable_timer`；`domain_platform.rs` 不在编译图） | 否 | G09/D09 |
| R3-ICD-011 F09.TimestampCorrelate | `KC/v0302/time_quality_v040.rs` · `TimestampCorrelate::correlate` | `SA/role_loader.rs:120` `ns_from_ticks`（单一来源） | 否 | G09/D09 |
| R2-ICD-058 F14.EventPublish | `KC/security/trace_events_v040.rs` · `TraceRing::publish` | `SA/signed_budget_trace.rs:233` `Trace::record`（仅 PMU budget trace prefix） | 否 | G14/D14 |
| R2-ICD-059 F14.TraceQuery | `KC/security/trace_events_v040.rs` · `TraceRing::query` | —（仅 `SA/signed_budget_trace.rs:337` seal；无通用 query） | 否 | G14/D14 |
| R2-ICD-060 F14.RecoveryCoordinate | `KC/security/recovery_obligation_v040.rs` · `RecoveryLedger::coordinate` | `SA/recovery.rs:484` `publish`（recovery proof 发布） | 否 | G14/D14 |
| R2-ICD-061 F14.ObligationQuery | `KC/security/recovery_obligation_v040.rs` · `RecoveryLedger::query` | `SA/recovery/durable.rs:286` `has_pending_persistence` | 否 | G14/D14 |
| R3-ICD-014 F14.EdgeExperienceView | `KC/security/edge_experience_v040.rs` · `EdgeExperienceView::report` | `SA/observations.rs:139` `snapshot`（role observation，不是体验视图） | 否 | G14/D14 |
| R2-ICD-062 F15.CandidateRegister | `KC/control_plane/f15_candidate_v040.rs` · `CandidateRegister::register` | —（无生产入口；工程验证接口） | 否 | G15/D15 |
| R2-ICD-063 F15.BenchmarkManifest | `KC/control_plane/f15_candidate_v040.rs` · `BenchmarkManifestRegistry::register` | —（无生产入口） | 否 | G15/D15 |
| R2-ICD-064 F15.EvidenceEvaluate | `KC/control_plane/f15_candidate_v040.rs` · `EvidenceEvaluate::submit` | —（无生产入口；无正式 Judge） | 否 | G15/D15 |

## 缺口与 owner 决定（按 M1 优先级）

### F12 CPU budget（7 接口）

**G12（缺的集成链路）**

- `Scheduler::admit` 是真实 signed business 调用（`SA/signed_business.rs:1634`），
  但 `window_admission` 只在 `unified-cpu-pool` 下编译；`Scheduler::new_with_window_ledger`
  / `attach_window_ledger`（`KP/tasks/scheduler/window_admission.rs:106,122`）没有
  signed caller attach，`Scheduler::admit` 的 window 检查（`KP/tasks/scheduler.rs:1338`）
  因而不会生效。`signed_business.rs:622` 的 `new_with_parent_budget` 只是父域总额
  入口，没有窗口账、子 grant 或扣减。
- 没有 `WindowLedger::activate/consume/complete/settle` 与 `Scheduler::dispatch/settle_dispatch`
  的同步；没有跨窗 `carry_debt`、窗口推进/回收、remove、RT/其他资源接入；
  `resource_bundle_v040` 全部 0 个 production caller。`signed_business` 的
  `BudgetProfile`/360 ms/90 ms 仍是候选参考值，不是 F12 冻结权威。
- 没有 F01/F09 的真实 supply/quality/clock generation 来源，也没有
  `WindowLedger` 的 `WindowKey`/`C_W^lo` 真实来源；窗口账目前只做了 host 算术向量。

**D12（需 owner 裁定）**

1. **单一权威**：M1 CPU-only 是否把现有 `Scheduler` 的 CPU 预算当成 F12.Reserve/
   F12.Settle 的真实实现（CPU 子集），还是必须等 `WindowLedger` 的完整多维账？
   两者不能同时是同一个 F12 权威。选定后须由 F12 owner 冻结
   `actual_symbol`、接口类型和 scope 映射。
2. **参数来源**：`C_W^lo`、`R_close`、360 ms 父域、90 ms 每核等谁提供、谁签署、
   哪些仍是候选；是否需要 F09 supply/clock generation。不得在绑定时新造数值。
3. **对象与证明**：`BindAdmission` 对应真实 `Dispatch`/object 的哪一步；
   `Settle` 的 consumption/proof 怎样映射到 `settle_dispatch`/实际停证明；
   `Bundle*`/`Delegate` 是否留在本 M1 切片之外。
4. **feature gate**：把 `unified-cpu-pool` 的 window gate 当作实验还是生产路径；
   如果接受，谁在哪个唯一构造点 attach，默认值不变的前提如何守住。

### F04 wait（6 接口）

**G04**

- 最新树已有默认关闭的 `v040-ipc-wait-bridge-trial`（`kernel/Cargo.toml:335`）。
  `SA/signed_syscalls.rs:8-10,55-56,115,172,313-417` 在每条 `Route` 放
  `RecvWaitBridge<1,1>`：第一次空队列阻塞在 `:370` 调
  `enroll_blocking_recv`（→ `KC/security/ipc_wait_bridge_v040.rs:162` → `WaitModel::enroll`）；
  `:387` 走 `timeout_blocking_recv`；成功 copyout + `finish_copy` 后 `:413` 调
  `complete_recv`；ACK 在 `:334` 重建桥。新 host 模型测试
  `crates/kernel-core/tests/v040_ipc_wait_wiring.rs` 覆盖了这些生命周期。
- 这仍只是 **trial**：feature 默认关闭；并行 `docs/implementation/v040-f04-wait-wiring-20261225.md`
  记录 feature `cargo check` exit 0 与 4 个 host wire 模型测试，但自述只有
  host/编译证据、无 native/QEMU/EL0，且不能称 binding；没有 `WaitModel::poll`、
  `cancel`、`acknowledge` 的 kernel caller。`BLOCKED` 仍由
  `SA/signed_resident.rs:2065` 恢复 SVC PC 后按下一个调度 turn 重试，没有 F02 park
  token/唤醒锁存，没有 F09 绝对 deadline timer，也没有受保护并发线性化。
- `submit_async_v040` 与 `buffer_transfer_v040` 没有生产入口；普通 IPC send/ack
  不能替代 stream attempt/lease/version 语义。

**D04**

1. **trial 是否算 BOUND 路径**：owner 是否接受默认关闭的
   `v040-ipc-wait-bridge-trial` 钩子作为 F04.WaitEnroll 的实际符号（若接受，
   仍须保留它的 host/feature-check 证据边界）；还是必须在默认 gate/ABI 路径上完成。
2. **wait 身份与状态 owner**：`WaitRef`/`wait_generation` 如何绑定本机现有
   `(endpoint_generation, recv_seq)`；桥状态置于 `Route` 是否可作生产状态；
   单 receive slot、`completion_held` credit、ACK 后重建桥的幂等/退休语义，
   与 `WaitModel::acknowledge` 谁是权威。
3. **park/wake 与完成顺序**：F02 的 park token/排队与通知锁存、F09 deadline timer、
   `BLOCKED` 重试替换、completion-before-enroll；cancel/timeout 不能删除真实结果；
   谁负责唤醒和退休。不得新造 syscall 号/ABI 字段。
4. **范围**：`CompletionPoll`/`CancelWait`/`ResultAck` 是否各自需要生产调用点；
   `SubmitAsync`/`BufferTransfer` 需要先有 F04 stream/version/lease 协议，不应在
   本轮以普通 IPC 语义冒充 BOUND。

### F13 capability（5 接口）

**G13**

- 现有 production gate 只有粗粒度检查：`SA/signed_syscalls.rs:134/145/187`
  （permits/dispatch/check_task_cap）和 `SA/signed_control.rs:76`（authorized）。
  `cap_record_v3::lookup_current_authorized` 只在 `unified-cpu-pool` feature 下存在，
  它从 `ipc_receive_v3::svc`（`KC/security/ipc_receive_v3.rs:575`）被调用，但 `svc`
  没有生产调用者。新 feature `v040-cap-validate-bridge-trial`
  （`crates/kernel-core/Cargo.toml:16`）的 current-row helpers
  （`KC/security/cap_record_v3.rs:811-829`，`KC/security/cap_validate_bridge_v040.rs:125-153`）
  没有默认 gate caller。
- 真正的 blocker 是没有 **root revocation 的生产权威**：watermark 只在调用方
  `StaticRootCandidateGate` 的内存 `RootRevocation`；`StaticControlCaps` 不持有它，
  `revoke()` 不与表状态原子提交。尚无跨 CPU 线性化/持久撤销；现有 `RevokeCap`
  （`SA/signed_syscalls.rs:242`）只撤 task-query 能力。
- 未接 `lookup_current` 的 `check_policy`、`ValidatedRoleManifest::can_act`、
  service generation、placement、`verify_live`/对象生命周期与 source_role 等门。
  bridge 只支持 depth-0 static snapshot-read 的窄形状。delegate/creation/audit
  projection 均无 production caller。

**D13**

1. 选出唯一 **实际 CapabilityValidate 入口** 与 authority owner（现有
   lookup/StaticControlCaps、unified 路径还是 cap_validate_bridge），以及谁在
   同一临界区完成最终 `admit` + 不可逆动作。
2. 指定 **当前撤销 watermark 的受保护 owner**（原子地关新用 + bump），并确认
   跨 CPU 线性化与持久化的最小 API/失败语义；没有它不能称撤销安全。
3. 决定 M1 是否只接受窄静态 snapshot-root 形状，还是需要一般对象/信息域/
   recipient/rights；若窄，由 owner 明确该接口在本切片的 scope，否则保持 UNBOUND。
4. 决定 DelegateAttenuated / AuthorizeCreation / AuditProjection 是否在 M1；
   现有 signed_control/recovery audit 是否可作 AuditProjection 的真实 owner；
   不能只因符号名字相近就 BOUND。

### F03 VM（7 接口）

**G03**

- F03 仍只有现有 `ReserveVm`/`MapOwned`/`Unmap` 路径（`SB/task_services.rs:1136,1139`；
  `SB/task_vm.rs:1715,1842,1964`），无 `ResidencyModel`/共享只读/回收压力/
  AI buffer 调用。`task_vm.rs:1165 reclaim` 是 unmap 内部的帧回收，不是
  `ReclaimRequest` 的压力域接口。
- `MapSharedReadOnly` 无路径；`residency_v040` 的 KV/lease/buffer 都没有
  真实 backing/owner；`AIBuffer*` 没有 F08 DMA/stop 证据；`MemoryDescribe` 没有
  memory 查询入口。
- 没有把真实 F12 窗口/页账、F13 授权、F09 clock、F05 backing 接入到这些映射
  或驻留路径。

**D03**

1. 选定 CPU-only VM 的第一真实入口（建议评审 `SB/task_vm.rs:1842 map` /
   `:1715 reserve`）；F03 与 F12 谁负责页/表预算、谁扣减、如何防止已有
   VM 账与 window ledger 重复记。
2. 定义共享只读的精确版本/信息域/全别名 TLB/cache 语义及 `map_generation`
   的 owner；当前没有 `MapSharedReadOnly` 生产路径。
3. 定义 residency/KV 的真实对象、lease、保留页与 reclaim 压力域；没有 F08
   stop proof 时 `AIBufferRetire` 必须保留，不得回收。
4. `MemoryDescribe` 若在 M1，需决定由哪个 owner 暴露当前映射视图及授权；否则
   维持 UNBOUND。

### F05 file（8 接口）

**G05**

- 生产入口是 `SA/signed_business/file_owner.rs:438` 的 ServiceCall 路径、
  `file_service_v4/transactions.rs:317/374` 等；没有 `WorkspaceStore`、
  `OutputObjects`、`EffectReceiptStore`、`ModelCache` 的生产 caller。
- `file_receipt.rs:129 → file_receipt_query_v4.rs:184` 是真实文件 receipt 查询，
  但使用 `ReceiptKey`（fs_uuid/boot/group/stream/request）不是 effect key/digest
  的 `F05.ReceiptQuery`；`file_read.rs:173` 是普通文件读，不是版本化输出范围。
- 没有 workspace 版本根/CoW、output seal/commit、effect key 幂等、
  model cache provenance 及 build/invalidation generation 的 production
  语义；也没有 F03 映射/F13 授权/F06/F14/F12 的接入。

**D05**

1. F05 owner 决定版本化 workspace/output object 的权威对象与真实落点：
   是在现有 `file_service_v4`/`file_owner` 上增量，还是新模型仍是候选；
   以及 `effect_key`/digest/`knowledge`/`receipt` 的唯一 owner 和持久性。
2. 决定是否复用现有 `MountedReceiptQuery` 的文件 receipt 作为 `ReceiptQuery`
   的真实实现（若复用，须做 key/digest/授权语义适配，而不是同名就绑）；
   `WorkspaceCommit` 用现有 fsync/ACK 还是需要新状态。
3. 明确 F05 的 F13 权限代、F03 映射、F12 预留/结算和 F06 恢复证据来源；
   ModelCache 的 backend/provenance/invalidation 规则没有 owner，不得冻结。
4. output/workspace/model cache 哪些在 M1 真实需要；不必要时保持 UNBOUND，
   不要因为候选模型测试通过就写入台账。

### F09 time（4 接口）

**G09**

- 生产时钟读仍是 `SA/role_loader.rs:111` `now_ns` / `:115` `read_clock_v3` →
  `crates/arch-aarch64/src/timer.rs:29 ticks`/`:15 frequency`；没有
  `time_quality_v040` 的 quality/error bound、clock domain/correlation 来源。
- 生产 timer 只有每 turn 的 `SB/task_services/parallel.rs:493` `timer::arm` 和
  `:495` `cpu::disable_timer`（`kernel/src/arch/aarch64/production.rs:1184` 同类）；没有 per-wait 的
  `Timers::arm` 对象、arm_generation、cancel/close/complete_fire 生产调用。
  `kernel/src/platform/virt/domain_platform.rs` 的 `close_timer` 接线不在
  default/catalog 的 kernel 编译图（见既有 default-path 审计）。
- `TimestampCorrelate` 没有校准/transition epoch；`ns_from_ticks` 只做单一
  clock 的换算。

**D09**

1. F09/F01 确定真实 clock domain、frequency/ticks 的 quality/误差界；是否
   允许把 `read_clock_v3` 视为 `TimeRead` 的实现，还是接口必须补 quality/
   error 字段。不得凭空填误差界。
2. 定义 timer 对象身份、generation、deadline 绑定、cancel/close 与回调退休
   的 owner；与 F04 wait/F02 park 共用同一个 timer owner，否则会双计时。
3. 决定 `TimerCancelClose` 是否在 M1；`cpu::disable_timer` 不能证明 close。
4. `TimestampCorrelate` 没有真实校准证据时必须在 M1 外或维持 UNBOUND。

### F14 trace（5 接口）

**G14**

- 没有 `TraceRing`/`RecoveryLedger` 生产 caller。现有 `SA/signed_budget_trace.rs`
  是 CPU0-owned、固定容量的 PMU 预算 trace prefix（`:233 record`，`:337 seal`），
  不是通用 `TraceRing`；`SA/observations.rs:139` 是角色观察快照，不是
  `EdgeExperienceView`。
- 现有 recovery（`SA/recovery.rs:484 publish`、`SA/recovery/durable.rs:286
  has_pending_persistence`、`recovery_proof_v2`）是独立证据链，不等于
  `RecoveryLedger` 的 obligation coordinate/query；没有通用 obligation
  registry、因果 trace 或跨 clock 关联。
- trace 的读取授权、范围、丢包/覆盖语义、producer 嵌套/迁移、source/quality
  都没有实际 owner；F15 的 `EdgeExperienceView` 也没有真实 probe/sample 源。

**D14**

1. 决定 F14 真实事件源与接入方式：扩展现有 `signed_budget_trace`/realtime trace，
   还是将 `TraceRing` 作为新 owner；必须冻结 event schema、origin/generation、
   request 关联与 F09 time。
2. 确定有权读 trace 的主体/范围（接 F13）、查询与 loss/wrap 质量语义；
   `TraceQuery` 无生产读取路径前不能 BOUND。
3. Recovery：确认现有 recovery proof store 是否就是 `RecoveryCoordinate`/
   `ObligationQuery` 的真实实现；否则由 F14 owner 定义 obligation registry、
   持久化/冷启动/reload 和 `UNKNOWN` 的义务。
4. EdgeExperienceView 必须用真实 F02/F04/F08/F09/F10/F15 事实；无 probe 时
   只能 NOT_MEASURABLE，不能以观测快照冒充。

### F15 validate（3 接口）

**G15**

- F15 是工程验证接口，不是运行期热路径。`KC/control_plane/f15_candidate_v040.rs`
  的 CandidateRegister/BenchmarkManifest/EvidenceEvaluate 没有 production
  caller；没有正式 TestRegistry 编号、Judge、真实 evidence origin 或 benchmark
  执行绑定。`docs/design/v0.4/r7.10/verification_matrix.csv` 527 行仍全部
  `NOT_RUN`；r710 candidate host tests 不是正式 `R7-*` 证据。
- 现有 `docs/design/v0.4/r7.10/verify_r710.py` 与
  `tools/verify_r710_{candidate_coverage,implementation_binding}.py` 仅静态
  自查/守卫，不能代替 `EvidenceEvaluate`。

**D15**

1. F15 owner/lead 决定正式 TestRegistry 映射、candidate ID、proof class、
   Judge 版本与证据归档；没有这些不得把模型测试提升为 `verdict`。
2. 决定 benchmark manifest 的真实 profile/toolchain/tree/CPU 与统计口径
   （17 基准只是候选）；F15 自身不在 runtime 入口。
3. 决定 `verify_r710`/host guards 是否只作为工程证据边；它们不能绑定为
   运行期 `EvidenceEvaluate`。

## 为什么“0 个可立即 BOUND”仍是硬结论

1. **没有 owner 冻结的实际符号**：45/45 的 `r710_selection_contract.actual_symbol`
   都是 null，`binding=UNBOUND`，`r78_actual_entry` 都是 `UNBOUND...`；
   `r710_implementation_binding.csv` 89/89 为 UNBOUND，design
   `interface_catalog.implementation_symbol` 89/89 为 UNBOUND。
2. **coverage guard 的 PASS 只证明候选指针存在**：当前
   `python3 -B tools/verify_r710_candidate_coverage.py` → `COVERAGE_ONLY_PASS`
   （89/89 covered, 0 no_model），它明确输出 `coverage_only=true`、
   `implementation_binding=NOT_CLAIMED`、`runtime=NOT_RUN`。
3. **真实生产 owner 符号没有覆盖合同形状**：Scheduler 只有 CPU/ThreadSpec，
   没有多维 bundle/对象/证据；IPC 目前只有默认关闭 trial 的
   enroll/complete/timeout 一段（无 poll/cancel/acknowledge/park/timer）；
   F13 bridge 只有静态 snapshot root
   且无 revocation watermark 权威；F03/F05/F09/F14/F15 的最近入口都不含
   候选接口的版本/证据/quality 字段。按“不改变默认语义、不臆造参数”不能把这些
   最近落点写成 BOUND。
4. **唯一的新增强钩子都是 feature 关闭**：`unified-cpu-pool`（prototype）、
   `v040-ipc-wait-bridge-trial`（kernel）、`v040-cap-validate-bridge-trial`
   （kernel-core）不在各自 default feature 集，且无 signed 生产 caller 完整接线；
   feature 试装也没有 kernel build/QEMU/native 证据。不能把“编译到 candidate
   adapter”误写成生产已实现。
5. **guard 不校验语义**：`tools/verify_r710_implementation_binding.py` 只做
   ID 集合、状态列、sha256 与 symbol 字面存在性检查。即便把
   `implementation_symbol` 填成现有 `Scheduler::admit` 能过静态守卫，也不代表
   它实现了 F12.Reserve 的完整契约。本报告拒绝这种“守卫过即 BOUND”。

## 最小可 BOUND 候选：R2-ICD-015 F04.WaitEnroll

选它是因为当前树中它已有真实 kernel 入口的默认关闭 trial 钩子，接线范围最小，
且不需要新 syscall/ABI/参数。**现在仍不能写 BOUND**：owner 尚未裁定 trial 是否
算实际路径；已有 feature `cargo check` + host wire 模型（`v040-f04-wait-wiring`），
但没有从真实 kernel 路径执行/无 QEMU/native/EL0 证据。

- 候选实现落点：`SA/signed_syscalls.rs:313` `Objects::receive`（经 `:370`
  `RecvWaitBridge::enroll_blocking_recv` → `KC/security/ipc_wait_bridge_v040.rs:162`
  → `WaitModel::enroll`）；trial 由 `kernel/Cargo.toml:335` 的
  `v040-ipc-wait-bridge-trial` 控制。source hash 须在最终提交树重算，不能用旧值。
- 已有证据：`v040-f04-wait-wiring-20261225.md` 记录 feature `cargo check` 0、
  `v040_ipc_wait_wiring` 4 个 host 协议测试 0；该测试文件自述不编译/不执行 kernel
  接线。要成为 BOUND 仍需补/裁定：
  1. **从真实 kernel 路径的证据**：在 catalog/signed 构建图开启
     `v040-ipc-wait-bridge-trial` 后实际经 `Objects::receive` 观测到 enroll/
     timeout/complete/ACK 的 host 可测钩子或 native trace；并独立复验 feature
     关闭时 default 行为不变（不加 syscall 号/不改寄存器输出）。当前
     `v040_ipc_wait_wiring` 只直接构造 `DirectionalEndpoint`+`RecvWaitBridge`，
     不覆盖 `Objects::receive`。
  2. **覆盖边界**：首次空队列返回 BLOCKED 并 enroll 一次；同
     `(generation,recv_seq)` 重试同一 wait_generation/同 deadline；消息先到
     时先取 ticket、不 enroll；`Timeout` 只退休当前 wait generation，不消耗
     seq/credit；copyout 失败或未 `finish_copy` 不 complete；成功 finish_copy
     才 `complete_recv`；native ACK/代际变化后旧 wait stale、桥重置；feature
     关闭时仍是原 BLOCKED 重试。
  3. 明确不把 `CompletionPoll`/`CancelWait`/`ResultAck` 一并 BOUND：生产路径
     没有 `WaitModel::poll/cancel/acknowledge` 调用，ACK 分支目前只是重建桥。
     `v040-f04-wait-wiring` 的边界 1 还指出 ACK 后整桥重建会丢弃 sticky
     completion、令 wait_ref/wait_generation 从 1 重启，默认启用前待 owner 裁定。
  4. 证据登记仍需保留 `verification_status=NOT_RUN`；上述是 host/feature 证据，
     不产生正式 `R7-F04-*` PASS。正式 cases `R2-ICD-015-N/E/C` 仍 NOT_RUN。
- 需要 owner 决定：接受默认关闭 trial 作为 BOUND 路径（D04-1），并冻结
  `implementation_symbol` 是 `Objects::receive` 还是 bridge entry，明确它不是
  WaitModel 的别名、且不覆盖 F04 其余接口（D04-2/3）。

## `verification_status` 全 NOT_RUN 是否仍正确

**是。** 当前树没有任何新的正式运行证据：

- ledger 89 行：`binding_status=UNBOUND` 89，`verification_status=NOT_RUN` 89；
- design `verification_matrix.csv` 527 行：`execution_status` 与
  `r78_verification_status` 均 527/527 `NOT_RUN`；`implementation_map.csv` 60 行
  均 `Proposed / UNBOUND` + `NOT_RUN`；`manifest.json` 的
  `runtime_status=NOT_RUN`、`formal_verdict=false`；guard 的正向声明计数全 0。
- 本轮只跑静态守卫，未跑 QEMU/AArch64 native/真实 EL0/正式 R7-* case；新出现的
  feature trial 及其 host wiring 测试也不是正式运行 PASS。即便未来某个
  `implementation_symbol` 设 BOUND，`verification_status` 仍应保持 `NOT_RUN`
  直到按原门取得真实运行证据。

## 下一步最小接线清单（按优先级）

1. **先冻结口径（owner gate）**：由 lead/F12/F04/F13 owner 确认“何为 BOUND”
   与是否接受默认关闭 trial 钩子；在 owner 签字前不要改 `docs/design` CSV 或
   `r710_implementation_binding.csv`。
2. **F04.WaitEnroll 最小先行**：落 D04-1/2/3 的 owner 决定后，补 kernel feature
   编译与真实 receive 路径测试（上节）；仅此一个接口、先不扩大 poll/cancel/ack。
   若 owner 不接受 trial，则它仍是 0，退回 F12 先做权威决定。
3. **F12 CPU budget**：先定单一账本与 supply/参数 owner；再决定是否让
   `Scheduler::admit`/`settle_dispatch` 成为 F12.Reserve/Settle 的 CPU-slice
   实现，并在真实 signed 构造点 attach `WindowLedger`（当前只有 opt-in
   `window_admission`，无 signed caller），同步 dispatch/consume/complete；
   `Bundle*`/`Delegate` 仍需 D12 决策，不能顺带 BOUND。
4. **F13.CapabilityValidate**：最小缺口是受保护的当前 revocation watermark
   （原子关新用 + bump）与其 owner；没有它不要接默认 gate。之后才讨论从
   `v040-cap-validate-bridge-trial` 的窄 static-root 形状扩到实际对象门；
   DelegateAttenuated/AuthorizeCreation/AuditProjection 暂不宣称。
5. **F03/F05/F09**：分别以 `task_vm.rs:1842 map`、`file_owner.rs:438` 及
   `file_service_v4/transactions.rs:317`、`role_loader.rs:115` +
   `parallel.rs:493` 为最近落点，先把 F12/F13/F09 的真实输入/owner 关系和
   版本/证据语义接上；当前没有一条足以 BOUND。
6. **F14/F15 最后**：先确定真实事件源、trace 读取授权、recovery obligation
   存储与正式 Judge/TestRegistry；静态 `verify_r710.py` 与 host guards 只是
   设计/工程自查边，不能代替 F15 的 `EvidenceEvaluate` 或任何 R7 运行证据。

## 复验命令（工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`）

| 命令 | 退出码 | 摘要 |
|---|---:|---|
| `python3 -B tools/verify_r710_implementation_binding.py` | 0 | `STATIC_BINDING_GUARD_PASS`；interfaces=89 ledger=89 bound=0 unbound=89；runtime=NOT_RUN formal=false |
| `python3 -B tools/verify_r710_implementation_binding.py --json` | 0 | 正向声明计数全 0；errors=[] |
| `python3 -B tools/verify_r710_candidate_coverage.py` | 0 | `COVERAGE_ONLY_PASS`；interfaces=89 coverage=89 covered=89 no_model=0 tests_files=33 |
| 只读统计（`csv`/`json`） | 0 | 45 M1 接口 actual_symbol=null 45/45；interface_catalog implementation_symbol 全 UNBOUND；verification_matrix 527/527 NOT_RUN |

未运行：cargo / QEMU / AArch64 native / EL0 / 任何正式 R7 验收。本报告没有修改
`docs/design/**`、binding ledger 或候选覆盖 CSV，也没有提升任何门。

## 后续 owner 决策材料（后加，不改变上文快照）

- [`r710-owner-decision-packet-20261225.md`](r710-owner-decision-packet-20261225.md)：
  针对本报告提名的 R2-ICD-015 F04.WaitEnroll，给出 5 个 owner 问题、A/B 方案和
  批准后才执行的字段清单；仍未改台账，当前 BOUND 数仍为 0。

## 后补（2026-12-26，default-enable slice；不改上文行号与快照）

- `v040-ipc-wait-bridge-trial` 已加入 `kernel/Cargo.toml` 的 default（仅
  `cyxia_startup_catalog` signed 构建实际编译；owner 可 revert），本文“feature 默认
  关闭”的文字为更早快照；见 `v040-f04-wait-default-enable-20261226.md`。
