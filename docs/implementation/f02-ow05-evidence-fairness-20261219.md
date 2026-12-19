# F02 OW05：慢 console cadence 下的 evidence starvation 公平排水

日期：2026-12-19。工作树 `work-v0303-f02-ow05-evidence-fairness`（任务 `task-44`），
分支同名，起点 `e8eebe17793b532a7dcd42b11abd457774b07b94`。依据诊断报告
`CyxiaOS_问题诊断_20261219T110356Z_e8_O1O2_host.md` §3.3/§4.1/§6：
不增加已授权 console turn 内的工作，只重排 `queue_activity` 的公平性。

## 1. 根因（已固定点）

`EvidenceFrame::Roles` 的 due 分支（`window >= proof_window`）总是先做 progress，
Budget/Business 虽然刷新 `proof_window = max(proof_window, window + 4)`，但当一次
console turn 跨越 >= `EVIDENCE_WINDOWS`(4) 个窗口时，下一次 Roles 恰好再次到期：

```
progress@W -> CPU@W+4 -> business@W+8 -> Roles@W+12 (window >= proof_window)
```

因此 Roles 的 fallback（`queue_recovery_report` / `queue_realtime_trace`）在慢 cadence
下永不执行。`CONTROL_FENCED`/`ROLE_STOP`、`V020_SEC_S_RECOVERY_BUDGET` 与
`RT_ADMIT..RT_COMPLETE` 被留在队列/环里，a3 的 `QMP response timeout` 与 e8 的
`TRACE_LOSS` 都可由该路径放大（诊断报告 §3.3，置信 0.85）。

## 2. 改动

只改：

- `kernel/src/arch/aarch64/production/signed_resident.rs`
- `tests/host/test_f02_rt_evidence_drain.py`（更新 + 新增状态机 harness）
- 新增 `tests/host/f02_evidence_fairness_harness.rs.in`
- 本报告

生产改动要点：

1. **有界运行期 fair-drain credit**（`DrainFairness`，`signed_resident.rs:4017-4068`）：
   - progress、Budget、Business 每个 evidence 帧 `grant()` 1 个 drain slot，最多累计
     `DRAIN_CREDIT_MAX = 3`（`:165`）；
   - 慢 cadence 下没有 natural Roles drain，due Roles turn 每次 `consume()` 1 个 slot，
     最多连续 3 个 Roles turn 各排 1 个 recovery/trace 帧；credit 归零后的下一个 due
     Roles turn 仍执行 progress，因此 progress/Budget/Business 不会被 trace 饿死；
   - 快 cadence 下 natural Roles turn（`window < proof_window`）仍按原路径排水，
     并 `clear()` 掉累计 credit，证据帧位置与周期完全不变（`spacing` 1/2/3 的旧 schedule
     由 harness 固定）。
2. **一个 drain helper，每次最多一帧**（`queue_drain_frame`，`:4073-4092`）：
   - recovery report 优先获得第一个 drain slot（`CONTROL_FENCED`/`ROLE_STOP` 先可见）；
     两者都 pending 时交替（recovery → trace → recovery → …），避免持续的 recovery
     事务把 `RT_ADMIT..RT_COMPLETE` 永久遮住，反之亦然；
   - 每次调用只走一个 sink，不循环；`queue_activity` 每个 console turn 仍只 enqueue
     0/1 帧。没有回退 DF04 的 post-poll in-turn loop、`console_turn` refill 或
     `queue_trace` 打包；没有新 writer/预算/阈值/记录格式。
3. `queue_activity` 增加 `&mut DrainFairness` 参数（`#[cfg(cyxia_business_realtime)]`）；
   `run_tasks` 在 console 状态初始化处建 `DrainFairness::new()`（`:3481`）并由
   cfg-split 的唯一 console 调用点传递（`:3784-3798`）。`console_turn` 的授权/结算/编码
   路径未改，仍是每个 grant 一次 `queue_activity`。
4. **Follow-up（runtime-parallel 回归修复）**：所有 fairness 行为必须只在
   `cyxia_business_realtime` 下编译。原先 `DrainFairness` 对全部 `cyxia_business_package`
   生效，导致非 RT 的 `v0303-group-parallel-trial`（runtime-parallel）evidence/console
   schedule 被重排，出现 `native contexts did not execute concurrently` 3x。现在
   `DRAIN_CREDIT_MAX`、`DrainFairness`、`queue_drain_frame`、`drain_fairness` 状态、
   `queue_activity` 的 fairness 参数与所有 grant/consume/clear 调用均加
   `#[cfg(cyxia_business_realtime)]`；非 RT 编译出与 OW05 前完全相同的 arm 行为：
   due Roles 直接 progress、Budget/Business 刷新 proof、natural Roles 只排 recovery
   report（`queue_recovery_report` 仍仅在 `cyxia_startup_catalog` 下），不读写任何
   fairness credit。`cyxia_business_realtime` 配置的 RT 行为与第一版一致。

## 3. 测试与证据

### 3.1 新增/更新的 host 测试

`tests/host/test_f02_rt_evidence_drain.py` 新增从生产源码原样提取
`DrainFairness` / `queue_drain_frame` / `queue_activity` / `EvidenceFrame` 的 Rust
harness（`f02_evidence_fairness_harness.rs.in`），用确定性 window 步进直接执行生产状态机：

- 慢 cadence（`spacing = 4, 5, 8, 13`，window 跳跃 >=4）：30 turn 中
  progress/CPU/business 各 5 帧，drain turn 恰为每个 cycle 的 3 个 earned slot
  （`2,3,4 / 8,9,10 / ...`），8 个 recovery report 与 7 条 trace 全部按序观察；
  first drain 是 `V020_SIGNED_CONTROL_FENCED`，其后 `RT_ADMIT`；
- recovery backlog（12 recovery vs 4 trace）下 trace 仍可见；trace backlog
  （4 recovery vs 12 trace）下 `CONTROL_FENCED`/`ROLE_STOP` 仍可见；
- fresh slow start：首个 due Roles turn 没有 credit，仍先 progress；随后
  CPU/business → `CONTROL_FENCED` → `RT_ADMIT` → `ROLE_STOP` → …；
- 无 drain 工作时即使 credit 非零，due Roles turn 仍直接 progress（12 turn 中
  progress/CPU/business 各 4 帧），credit 不会阻塞正常证据序列；
- fast cadence（`spacing = 1, 2, 3`）：progress 首次位置/周期与旧 schedule 相同
  （1→5/6、2→3/4、3→3/4），natural drain 仍发生且两源都能排水；
- 所有 harness turn 断言每 turn 最多 1 帧。
- **非 RT cfg 回归（follow-up）**：同一 harness 以
  `--cfg cyxia_business_package --cfg cyxia_startup_catalog`（**不带**
  `cyxia_business_realtime`）再编译一次：
  - 慢 cadence `spacing = 4, 5, 8, 13`：保持原 fixed point，30 turn 中
    progress/CPU/business 各 10 帧、每 3 turn 一次 progress，recovery/trace
    一帧都不排（证明 fairness 未泄漏到非 RT）；
  - fresh slow start：progress/CPU/business 仍按 `0,3,6,9` / `1,4,7,10` /
    `2,5,8,11` 原顺序；
  - fast cadence `spacing = 1, 2, 3`：原 natural drain 只排 recovery reports
    （按序），不排 trace，evidence schedule 不变。
- Python 源码 pin 新增：所有 fairness 定义/状态/参数/调用带
  `#[cfg(cyxia_business_realtime)]`；`queue_activity` 调用点有 RT/non-RT 两个 cfg 分支；
  对 `queue_activity` 做 RT-gated item 剥离后，非 RT 视图不含 `fairness`/
  `queue_drain_frame`/`DRAIN_CREDIT_MAX`，并保留原 `queue_progress`、proof refresh、
  Budget/Business 与 `queue_recovery_report` 语句。
- 另有 Python 源码 pin：credit 上限/`grant`/`consume`/`clear`、三个 evidence 臂各
  `grant()` 一次、Roles due 分支只在 credit 非零时 drain、Roles fallback 无循环、
  `queue_activity` 只有定义 + RT/non-RT 两个 cfg 分支的单一调用点、`EVIDENCE_WINDOWS=4` 不变的 proof 刷新；
  `queue_activity`/`queue_drain_frame` 均无 loop。

### 3.2 实际命令与结果

所有命令均在上述工作树执行（`git cyx-run` 外置 target）。

| 命令 | 退出码 | 结果 |
| --- | --- | --- |
| 合并 14 个 host 模块（`test_f02_rt_evidence_drain`、`test_signed_console_retry`、`test_v0303_realtime_default`、`test_realtime_observation`、`test_signed_scheduler_settlement`、`test_signed_runtime_recovery`、`test_signed_resident_fence`、`test_signed_startup_wait`、`test_f02_coordination_pacing`、`test_signed_worker_dispatch`、`test_signed_startup_packages`、`test_f02_rt_default_capture_replay`、`test_f02_rt_media_topup_recovery`、`test_f02_startup_decision_budget`） | 0 | `Ran 102 tests ... OK`；其中 evidence fairness Rust harness 输出 `5 passed; 0 failed`（RT）与 `2 passed; 0 failed`（non-RT），console retry `17 passed; 0 failed`，日志 `/Volumes/MacData/CyxiaOS/v0.30.3/tmp/ow05-host-suite.log` |
| `git cyx-run cargo fmt --all -- --check` | 0 | 无格式差异 |
| `git diff --check` | 0 | 无空白错误 |
| `git cyx-run env CYXIA_STARTUP_CATALOG_DIR=/Volumes/MacData/CyxiaOS/v0.30.3/tmp/df04-fixture-on/catalog CARGO_TARGET_DIR=/Volumes/MacData/CyxiaOS/v0.30.3/tmp/ow05-target cargo check --locked --offline --target aarch64-unknown-none-softfloat -p cyxia-kernel` | 0 | build script 输出确认启用 `cyxia_startup_catalog`、`cyxia_business_package`、`cyxia_business_realtime` 三个 cfg |
| `git cyx-run env CYXIA_STARTUP_CATALOG_DIR=/Volumes/MacData/CyxiaOS/v0.30.3/tmp/ow05-nonrt-catalog CARGO_TARGET_DIR=/Volumes/MacData/CyxiaOS/v0.30.3/tmp/ow05-target cargo check --locked --offline --target aarch64-unknown-none-softfloat -p cyxia-kernel` | 0 | 非 RT cfg 编译通过；build script 输出有 `cyxia_startup_catalog`、`cyxia_business_package`，**无** `cyxia_business_realtime` |
| `... cargo check ... -p cyxia-kernel --features v0303-group-parallel-trial`（`CYXIA_STARTUP_CATALOG_DIR=/Volumes/MacData/CyxiaOS/v0.30.3/tmp/ow05-nonrt-group-catalog`） | 0 | runtime-parallel 的 group-parallel 非 RT 配置编译通过，cfg 无 `cyxia_business_realtime` |
| `git cyx-run env CARGO_TARGET_DIR=/Volumes/MacData/CyxiaOS/v0.30.3/tmp/ow05-target cargo check --locked --offline --target aarch64-unknown-none-softfloat -p cyxia-kernel` | 0 | 默认（无 startup catalog/realtime cfg）配置同样编译通过 |

以上均为 host/source/compile 级证据；**未运行 QEMU/native**。

## 4. 残余 / 未验证

- 本轮不宣称 RT trial 通过。修复只移除“慢 cadence 下 fallback 永不执行”的确定性
  starvation；固定每 turn 最多一帧、现有 console quota 与 192 条 trace ring 仍可能
  在高事件率/极慢 cadence 下产生 `RT_TRACE_LOST`（DF04 的容量/配额残余仍在），需要
  新 head 的 native RT trial 重跑确认。
- 为使 recovery 与 trace 在慢 cadence 下都能可见，两者 pending 时 drain slot 交替
  （recovery 仍拿第一个 slot）；这改变了旧 fallback 的“recovery 永远优先、可能饿死
  trace”顺序，但 fast cadence 的 evidence schedule 已由测试固定不变。
- 慢 cadence 下 3 个 evidence 帧可累计 3 个 drain credit；这是有界的（`DRAIN_CREDIT_MAX=3`，
  credit 归零后下一个 due Roles turn 必为 progress）。如果后续 owner 要求更偏向
  progress，可调整该上界，但需重算本报告的 cadence 证据。
- 未改 verifier、O1/O2、CHANGELOG、设计册、manifest、失败记录或门状态；未 push。
- follow-up 只恢复非 RT 原 schedule、保留 RT 原行为；它不解释或修复 runtime-parallel
  的并发断言本身，只是移除本 lane 引入的非 RT scheduling 变化。需在集成新 head 上重跑
  runtime-parallel native owner（及 RT trial）确认。
