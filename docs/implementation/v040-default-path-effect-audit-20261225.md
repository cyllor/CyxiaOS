# V0.4.0 未提交改动「默认路径 / 编译图」影响审计（2026-12-25）

- 工作树：`/Volumes/MacData/CyxiaOS/v0.4.0`；分支 `work/v0.4.0-20261225`；
  HEAD `695dc371e8b98b13ff14e7531ee19feabd9ebafa`。
- 审计快照：2026-12-25 23:31 CST。审计期间工作树仍在被并行写入
  （`signed_business.rs` 23:26、`reclaim_v040.rs`/`tasks.rs` 23:27-28、
  `submit_async_v040.rs`/`buffer_transfer_v040.rs`/`security/mod.rs` 23:29）；
  本报告按该时点判定，之后新增/修改不在本快照内。
- 范围：`git diff HEAD`、`git status --untracked-files=all`、AArch64 default-features
  `cargo check` 的 dep-info、并行 F12 验证留下的 catalog target dep-info、源码 CFG
  与调用点。**未改任何 Rust 源码/测试/构建配置，未改 `docs/design/**`，未提升任何门。**
  本次只写 `docs/implementation`（本报告 + 下面「既有文档修正」列出的文件）。

## 结论（对应三个问题）

1. **AArch64 default-features 的 `cargo check`（未设 `CYXIA_STARTUP_CATALOG_DIR`）没有编入
   本轮改过的任何 `kernel/src/**` 源码。** 它选 `production/resident.rs`，不选
   `production/authorized.rs`；所以 `signed_syscalls.rs`/`signed_resident.rs` 的 F04 blocking、
   `signed_business.rs` 的 F12 构造、`domain_platform.rs` 的 F09 timer delivery/close、
   `domain_tasks.rs` 的 F11 比值，在这一配置下都不是「已生效」。
2. **在 catalog 打开的 signed path 里，F04 blocking 是真实接入的 native syscall 改动；
   F12 signed business profile 也接入了 `new_with_parent_budget`（数值不变）。**
   两者分别只在 `cyxia_startup_catalog` / `cyxia_business_package` 下编译。
3. **`kernel/src/platform/virt/domain_platform.rs` 不在默认、也不在已发现的任何 kernel
   编译图。** 其中 F09 `close_timer` / `delivery_permitted` / `complete_fire` 的接线没有
   生效；round2/round6 把 F09 列为「已接」是错的，已修正。`kernel/src/runtime/tasks/domain_tasks.rs`
   同样未编译，round1 的 F11 比值修正当前没有生产效果。
4. **默认依赖库确实新增了候选模块的编译（不只是 host tests）。** fresh dep-info 中 34 个
   untracked 源码 `.rs` 有 32 个编入默认 AArch64 依赖 crate（kernel-core/prototype/ai-fs）；
   另有 12 个改过的 tracked `.rs` 也在编译（含模块声明与库模型）。但除下述接线外，
   这些候选没有生产 caller，只有 `pub mod` 与 candidate→candidate 引用。
5. **唯一进入默认可编译库的既有 API 语义变化是 `ipc_receive_v3::reserve_receive`**
   （deadline 判断移到「确实无消息」之后，`ipc_receive_v3.rs:343-355`）。当前默认编译的
   调用点传 `nonblocking=true`，新 blocking 分支只在 signed path/tests；故当前默认行为
   未变，但这是公共 API 语义变化，后续接线前需 owner 确认。

## 编译图证据

- 已运行（cwd 上列工作树）：
  `git cyx-run cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --locked --offline`
  → exit 0，`Finished dev ... in 3.68s`，46 warnings（2026-12-25 23:30）。
- `target/aarch64-unknown-none-softfloat/debug/deps/cyxia_kernel-*.d`（23:30:45）的 kernel
  源码集合中 `signed_syscalls`、`signed_resident`、`signed_business`、`domain_platform`、
  `domain_tasks` 的命中数均为 **0**；其编译源为 `production/resident.rs`。
- 同 target 的 build script output 没有 `rustc-cfg=cyxia_startup_catalog` 或
  `cyxia_business_package`（即上一条是未设 catalog 的 default-features 图）。
  创建 cfg 的源码：`kernel/build/startup_catalog.rs:18-44`
  （`CYXIA_STARTUP_CATALOG_DIR` + `v020-production` → `cyxia_startup_catalog`）与
  `kernel/build/business_package.rs:185-191`（catalog 含 business-package 时才发
  `cyxia_business_package`）。
- 并行 F12 验证留下的 catalog target
  `/Volumes/MacData/CyxiaOS/v0.30.3/tmp/v040-f12-wire-target/aarch64-unknown-none-softfloat/debug/deps/cyxia_kernel-06f7dd173a1d892c.d`
  （23:27）中：`signed_business` 30 处、`signed_resident` 9 处、`signed_syscalls` 3 处、
  `authorized` 3 处；`domain_platform`、`domain_tasks` 仍为 **0**。同 target 的 build output
  实际含 `rustc-cfg=cyxia_business_package`、`cyxia_startup_catalog`、`cyxia_signed_resident`。
- CFG 链：`kernel/src/arch/aarch64/smp.rs:94-103`（`cyxia_startup_catalog` 才选
  `production/authorized.rs`，否则 default `v020-production` 选 `production/resident.rs`）→
  `kernel/src/arch/aarch64/production/authorized.rs:40-43`（编译 `signed_resident` +
  `signed_syscalls`）。`kernel/src/composition/aarch64.rs:85-157` 的 `mod` 清单没有
  `domain_platform` 或顶层 `runtime`。
- 边界：`production/signed_resident.rs` 在显式 `v020-production-signed-resident`
  诊断 feature 下也会经 `production.rs:155-160` 编译，但那是 `cyxia_signed_scratch_catalog`
  （`startup_catalog.rs:14-16,39-44`），不是 `cyxia_startup_catalog`；新增 `BLOCKED`
  分支本身有 `#[cfg(cyxia_startup_catalog)]`（`signed_resident.rs:2064`），所以在该诊断
  feature 下也不执行。
- 全仓搜索 `domain_platform`：除该文件自身、测试对其子模块的 `#[path]`（例如
  `crates/prototype/tests/domain_platform.rs:143` 只引入 `irq_metrics.rs`）与 docs 外，
  没有 `mod domain_platform` / `#[path = ".../domain_platform.rs"]`。`domain_tasks.rs`
  同理：只有 `domain_tasks/*.rs` 的零散子文件被 host test 引入，整文件不在 `.d` 中。
- fresh check 后：`crates/prototype/src/domains/tasks/reclaim_v040.rs`、
  `crates/kernel-core/src/security/{submit_async,buffer_transfer}_v040.rs` 等都出现在
  `cyxia_kernel_core-*.d` / `cyxia_prototype-*.d` 中；`crates/net-transport/src/`
  两个候选文件不在（该 crate 非 AArch64 default 依赖）。所以「候选只在 test」不准确：
  **它们进了默认库的编译，但没有进入任何生产调用边。**

## 真实默认 / signed 接入清单

| 项目 | 位置（file:line） | 默认 AArch64 dep-info | 判定 |
|---|---|---|---:|---|
| F04 blocking send/recv | `kernel/src/arch/aarch64/production/signed_syscalls.rs:279-293,320-344`；`signed_resident.rs:2064-2076` 的 `BLOCKED` 分支；新 API 在 `crates/kernel-core/src/security/ipc_receive_v3.rs:278-297,386-410` | **否**（仅 catalog target 有） | 真实 **signed path** 行为改动；非 catalog 的 default-features check 不含它 |
| F12 父域预算构造 | `kernel/src/arch/aarch64/production/signed_business.rs:616-635` 调 `crates/prototype/src/domains/tasks/scheduler/profile.rs:208-224` 的 `new_with_parent_budget` | **否**（catalog+business package target 有） | `SIGNED_PROFILE` 100/10/90/70/360ms 逐字段等于旧 `REFERENCE`（`profile.rs:130-143`），**数值行为不变**；仅构造入口改变 |
| F09 timer delivery/close | `crates/prototype/src/domains/platform/timer.rs:12-54,172-410`（compiled）；接线的 `kernel/src/platform/virt/domain_platform.rs:534-541,582-591,636-656` | timer 模型：是；`domain_platform`：**否** | F09 **未接默认**，`domain_platform` 接线是未编译文本；`crates/prototype/tests/domain_platform.rs` 测的是 prototype host model（26 passed），不是 kernel 文件 |
| F11 `common_metrics` 比值 | `kernel/src/runtime/tasks/domain_tasks.rs:1996-2016` | **否** | 未编译；该修正当前无生产效果（round1 已注明） |
| 既有 API `reserve_receive` 语义 | `crates/kernel-core/src/security/ipc_receive_v3.rs:343-355` | 是（库） | 只在 `nonblocking=false` 时可见；默认 compiled 调用点 `crates/kernel-core/src/control_plane/d05_owner_v0199.rs:335-344` 传 `true`（第 340 行）；`signed_business/file_owner/client_read.rs:2415-2422` 也传 `true`。`svc::receive`（`ipc_receive_v3.rs:655-690`，接受 `a[4]&1`）无生产 caller。新 `send_wait`/`reserve_receive_wait` 仅 `signed_syscalls` + tests |
| 候选模块（其余全部） | 主要 `pub mod`：`crates/kernel-core/src/security/mod.rs:66-84,108-114`；`control_plane/mod.rs:15-25`；`v0302/mod.rs:15`、`v0302/budget.rs:17-18`；`crates/prototype/src/domains/tasks.rs:3-9`；`crates/ai-fs/src/lib.rs:8,10,11,13` | **是（仅编译）** | 没有生产 caller；为 host/纯状态模型，见下 |

已检查为「只是模型」的候选（均无默认 caller；只出现在 `pub mod`/相互引用/测试）：
F01 `hal_capability_v040`；F02 `agent_graph_v040`/`compute_result_v040`；F03 `memory_cold`/
`reclaim_v040`/`residency_v040` + `memory.rs` 的 `SharedImmutable`/共享只读；F04 `ipc_wait_v040`/
`ipc_wait_bridge_v040`/`buffer_transfer_v040`/`submit_async_v040`；F05 `effect_receipt`/
`model_cache`/`output_object`/`workspace`；F06 `checkpoint_cut_v040`/`checkpoint_plan_v040`；
F08 `device_query_v040`/`device_submit_v040`；F09 `time_quality_v040`；F10 `cost_observation_v040`/
`energy_policy_v040`；F11 `ai_observation_v040`/`attachment_state_v040`；F12 `window_ledger`/
`resource_bundle_v040`；F13 `cap_family_v1`/`cap_creation_audit_v1`/`cap_validate_bridge_v040`；
F14 `trace_events_v040`/`edge_experience_v040`/`recovery_obligation_v040`；
F15 `f15_candidate_v040`。F07 `connection_pool`/`stream_window` 连默认 AArch64 编译图都不在
（net-transport 非 default 依赖），但由 host/lib tests 编译。

其它无生产效果的改动：`scheduler.rs:1492-1496` 是注释；`scheduler/profile.rs` 新方法是显式入口但
默认 `Scheduler::new()`/`REFERENCE` 未改；`mapped_backing.rs:168-172` 只加 `lease_generation()`
访问器；`timer.rs` 状态机在 library 中编译但默认源码扫描没有任何 `Timers`/`TimerBackend`
调用者（只有它自身）；`memory.rs` 新增 variant/字段但 default compiled 源码没有该 `Memory`
使用者；`ai-fs`/`kernel-core` 模块声明仅扩大编译图。

## 既有文档修正（只改 docs/implementation）

1. `v040-r710-gap-closure-round2-20261225.md`：改首段「F09 timer 状态机已由 domain_platform
   调用」为「只有 prototype 库模型，domain_platform 文件不在编译图」，并注明 F04 blocking
   只在 `CYXIA_STARTUP_CATALOG_DIR` 的 signed path；F12 表/尾部补后续 signed business 接入口
   指向 `v040-f12-default-wiring-20261225.md`。
2. `v040-r710-gap-closure-round6-20261225.md`：同上（F09 close 接线、「唯一已接默认」、
   F12 无 production caller 等表述已改为目录范围的口径）。
3. `v040-r710-gap-closure-20261225.md`：F11 修正处注明 `domain_tasks.rs` 不在默认编译图、无生产效果。
4. `v040-candidate-model-audit-b-20261225.md`：B-01 补充 signed startup 只在 catalog 下编译；
  记录同轮把 F09 timer 列为默认是错误，并注明 round2/6 已按本审计修正。
5. `r710-candidate-coverage-20261225.md`：「所有候选都是未接默认路径的 host/纯状态模型」改为
   「候选模块已编入默认依赖 crate 但无 production caller；F04/F12 例外仅条件编译」，
   并修正「都没有接入真实 ABI/syscall」的绝对说法。
6. 本报告为新增；`docs/design/**` 没有由本任务改动（工作树里已有的 design 改动不是本任务所写）。

## 仍未确定 / 不覆盖

- 未运行 QEMU / 真实 EL0 / native 运行；未跑测试。仅有 `cargo check`（exit 0）与 dep-info。
- catalog 图是读并行 F12 验证留在
  `/Volumes/MacData/CyxiaOS/v0.30.3/tmp/v040-f12-wire-target` 的结果；未重做独立 catalog
  构建，也不把它当作签名有效/运行 PASS。未审计其它 feature（x86_64 `os-runtime`、
  net-transport 各 feature、原型 diagnostic）下的候选可达性。
- 工作树有并行写入；本报告之后可能再有改动。重新判定时应先比对 `git status` 与上述
  dep-info 时间。
- `reserve_receive` 语义变化是否应作为独立变更记录，需 owner；当前 default compiled 调用
  都走 `nonblocking=true`。
- 并行新增 `reclaim_v040.rs` 后，`r710_candidate_coverage.csv` 已为 87
  `CANDIDATE_UNBOUND` / 2 `NO_MODEL`，但 `r710-candidate-coverage-20261225.md` 的计数
  仍是 86/3（同时 `submit_async_v040`/`buffer_transfer_v040` 新文件已出现）；这属于 coverage
  owner 的计数收尾，未在本审计中代替其裁决，特此标记。

**无门提升；R7.10 仍 Proposed / runtime NOT_RUN；上述「已接入」不构成任何 R7-* PASS。**
