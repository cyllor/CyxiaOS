# V0.4.0 / R7.10 候选模型独立审计 B（F01/F04/F07/F08/F09/F10/F11/F14/F15，2026-12-25）

- 工作树：`/Volumes/MacData/CyxiaOS/v0.4.0`
- 分支 / HEAD：`work/v0.4.0-20261225` / `695dc371`
- 设计状态：Proposed / independent review pending；runtime `NOT_RUN`。
  本轮未改 `docs/design/**`，未提升任何门、未新增 syscall/ABI、未运行
  QEMU/native/EL0。审计只读；除本报告外未写文件，未改 Rust 源码或测试。
- 方法：逐个通读候选模型、集成测试与默认路径引用，围绕代际/旧句柄、UNKNOWN、
  expected generation、终态唯一、重复完成/重复释放、取消与停止分离、负向断言
  做对抗性走查；对模型入口做全仓引用检索（排除 `tests/` 与定义文件）。

## 范围与结论

| 分册 | 候选 / 改动 | 对应测试 | 结论 |
|---|---|---|---:|
| F01 | `crates/kernel-core/src/security/hal_capability_v040.rs` | `tests/hal_capability_v040.rs`（13） | 未发现确认缺陷 |
| F04 | `security/ipc_wait_v040.rs` | `tests/v040_ipc_wait.rs`（13） | 未发现确认缺陷 |
| F04 | `security/ipc_receive_v3.rs` blocking 增量 | `tests/v040_ipc_blocking.rs`（5） | 见 B-01（默认路径说明不符） |
| F07 | `net-transport/src/stream_window.rs` | `tests/stream_window_v040.rs`（10） | 未发现确认缺陷 |
| F07 | `net-transport/src/connection_pool.rs` | `net-transport --lib`（40，含内置测试） | 未发现确认缺陷 |
| F08 | `security/device_query_v040.rs` | `tests/device_query_v040.rs`（11） | 未发现确认缺陷 |
| F09 | `prototype::domains::platform::timer.rs` 状态机 | `prototype --test domain_platform`（26） | 未发现确认缺陷 |
| F09 | `v0302/time_quality_v040.rs` | `tests/time_quality_v040.rs`（10） | 未发现确认缺陷 |
| F10 | `control_plane/cost_observation_v040.rs` | `tests/v040_cost_observation.rs`（8） | 未发现确认缺陷 |
| F10 | `control_plane/energy_policy_v040.rs` | `tests/energy_policy_v040.rs`（11） | 未发现确认缺陷 |
| F11 | `control_plane/ai_observation_v040.rs` | `tests/ai_observation_v040.rs`（10） | 未发现确认缺陷 |
| F11 | `control_plane/attachment_state_v040.rs` | `tests/attachment_state_v040.rs`（11） | 未发现确认缺陷 |
| F14 | `security/trace_events_v040.rs` | `tests/trace_events_v040.rs`（9） | 未发现确认缺陷 |
| F14 | `security/recovery_obligation_v040.rs` | `tests/recovery_obligation_v040.rs`（15） | 见 B-02（待 owner） |
| F14 | `security/edge_experience_v040.rs` | `tests/edge_experience_v040.rs`（14） | 未发现确认缺陷 |
| F15 | `control_plane/f15_candidate_v040.rs` | `tests/f15_evidence_v040.rs`（23） | 未发现确认缺陷 |

候选核对的几个具体事实：

- 未知不变成 0/true：HAL `effective_state`/`query`（`hal_capability_v040.rs:306-320,453-479`）、
  F08 缺 fact/版本不符 `Unknown`（`device_query_v040.rs:391-402`）、F09 未知质量不比较
  （`time_quality_v040.rs:306-320,396-420`）、F10/F11 未知质量拒绝、F14 体验及 F15
  `NotMeasurable`/`NotRun` 的区分均有实现与断言。
- scope=true 缺 probe：`edge_experience_v040.rs:965-977` 返回
  `NotMeasurable(MissingProbe)`；F15 `verdict`（`f15_candidate_v040.rs:1178-1212`）
  将 `InScopeProbeMissing` 置 `NotMeasurable`，`aggregate`（:1220-1241）不计 PASS。
- 旧代/旧句柄：wait 的 `advance_generation`/`retire_wait`、stream window 的完整
  `StreamRef`+generation 查找、connection pool generation ticket、device reset 后的
  capability/authority 代、time quality 的 `check_current`、timer 的 arm_generation
  均有拒绝路径；测试包含 stale/旧 generation 负例。
- cancel 不证明 stop：timer 的 Firing→Pending（`timer.rs:220-237,380-387`）不给
  回调完成背书；F04 wait 的 cancel 只可选一个等待终态，`ResultAck` 只是传输 ACK。
- 赢家/单次释放：F04 completion 的 `released_wait`（`ipc_wait_v040.rs:384-435`）
  使同一 completion 至多释一个 wait；completed/timeout/cancel 只有一个终态；F15
  的 `failure` 封存（`f15_candidate_v040.rs:1148-1172`）不被后续 PASS 覆盖。
- 负向覆盖并非只有正向：以上测试清单含 stale generation、容量、duplicate、
  conflict、cancel/timeout race、missing probe、unknown quality、失败不回写等断言。

**结论：除 B-01（既有说明与实际接线不一致）和 B-02（需 F14 owner 裁决的设计
问题）外，未发现可确认的候选模型实现缺陷或错误正向断言。本轮无代码/测试修复，
无新增回归断言。**

## B-01（已确认：既有说明与真实接线不符，未改 docs）

- 位置：`docs/implementation/v040-r710-gap-closure-round2-20261225.md:5-6`
  写“本轮所有新增能力都是候选/局部模型，没有接入默认入口”；同表 :15 和源码相反。
- 证据：AArch64 signed startup 的 `kernel/src/arch/aarch64/production/authorized.rs:1,40-43`
  编译 `signed_resident`/`signed_syscalls`（仅设置 `CYXIA_STARTUP_CATALOG_DIR` 产生
  `cyxia_startup_catalog` 时，`arch/aarch64/smp.rs:94-96` 才选 `authorized.rs`；未设
  env 的 default-features check 走 `production/resident.rs`）；`signed_syscalls.rs:279-293,320-344`
  直接调用新 `ipc_receive_v3::send_wait`/`reserve_receive_wait`（定义于
  `crates/kernel-core/src/security/ipc_receive_v3.rs:273-293,381-404`）；
  `signed_resident.rs:2064-2075` 的 `BLOCKED` 分支恢复 SVC PC 并 `EndTurn`。
  这些分支由 `cyxia_startup_catalog` 编译启用；至少 F04 blocking 是实际 native
  syscall 行为变更，不是仅在测试中调用的纯模型。`ipc_wait_bridge_v040.rs:14-20`
  也明确说明默认 blocking 路径未接 WaitModel。
- 补充（`v040-default-path-effect-audit-20261225.md`）：同轮把 F09 timer 的
  `domain_platform` 接线也列为“默认”有误；该文件不在任何 kernel/默认编译图，接线
  未生效。原文的 `F09 timer 实际已接` 说法已按该审计修正。
- 影响：会低估本轮 F04 改动的真实回归面，且使“候选均未接默认路径”的 blanket
  claim 无法用于复审/门证据。该 claim 属于既有 docs；本轮按边界未修改，建议 lead
  在下一份报告中改为“大多数为未接线候选；F04 blocking 已改 signed native 路径
  （受 catalog profile 条件编译）”。
- 修复：当时未改；后续已按 default-path audit 修正 round2/round6 的相应表述。

## B-02（待 F14 owner 确认，未修）

`RecoveryLedger::advance_generation`（`recovery_obligation_v040.rs:565-577`）后，
旧 obligations 仍被 query 枚举为 `unfinished`，但 `authorized_slot_index`
（:971-988）对 `original.generation != self.generation` 的键一律 `Stale`，故
`settle_by_owner`（:679-700）、`attach_stop_proof`（:620-642）、`coordinate`
（:719-762）都无法作用；没有 re-admit/re-bind 或显式代际迁移 API。现有测试
`tests/recovery_obligation_v040.rs:520-540` 还把旧代 `settle_by_owner` 为 `Stale`
固定下来。于是“旧义务一直 unfinished”永远无法清零。

该点与 F14 设计 `modules/F14_Observability_Recovery.md:149`（冷 OFF/重启后从持久
真实义务清单恢复）及 :35（独立确认实际义务终态）存在待解释张力，也与本模块
:565-568 “must remain visible until an owner resolves them” 的说明不一致。是否
允许“当前 token 仅对旧代义务做 owner settlement”，还是需要显式 re-bind，应由
F14 owner 决定；属契约级选择，未做小修，也未把它写成已通过。

## 验证命令与退出码

cwd 均为 `/Volumes/MacData/CyxiaOS/v0.4.0`，均经 `git cyx-run`。

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-kernel-core --test hal_capability_v040 --test v040_ipc_wait --test v040_ipc_blocking --test device_query_v040 --test time_quality_v040 --test v040_cost_observation --test energy_policy_v040 --test ai_observation_v040 --test attachment_state_v040 --test trace_events_v040 --test recovery_obligation_v040 --test edge_experience_v040 --test f15_evidence_v040 --locked --offline` | 0 | 13 个测试二进制共 153 passed（13/13/5/11/10/8/11/10/11/9/15/14/23） |
| `git cyx-run cargo test -p cyxia-kernel-core --lib --locked --offline` | 0 | 1023 passed |
| `git cyx-run cargo test -p cyxia-prototype --test domain_platform --locked --offline` | 0 | 26 passed |
| `git cyx-run cargo test -p cyxia-prototype --lib --locked --offline` | 0 | 55 passed |
| `git cyx-run cargo test -p cyxia-net-transport --test stream_window_v040 --locked --offline` | 0 | 10 passed |
| `git cyx-run cargo test -p cyxia-net-transport --lib --locked --offline` | 0 | 40 passed（含 connection_pool 内置测试） |

未运行：QEMU / AArch64 native / 真实 EL0 / 全量 workspace。未修改源码/测试，
因此无新增回归断言可列；本轮没有提升任何正式门。
