# F02 OW07：有界 RT trace loss 不覆盖已完成后段调度事实

日期：2026-12-19。工作树 `work-v0303-f02-ow07-bounded-loss`（任务 `task-46`），
分支同名，起点 `16f42208eee4787d350ff7b15bcc1694310976d4`。依据
`CyxiaOS_问题诊断_20261219T051006229Z.md` §6 P1#7 的 owner 授权实施：让
`RT_TRACE_LOST` 不再在读取时中止 capture，并在有界、可重同步的条件下只凭最后
一次 loss 之后完整观测到的作业判定 PASS。

本报告只覆盖 verifier 与 host 回归；不改 guest、`RECORDS=192`、`TIMEOUT_SECONDS=90`、
O1/O2/O5/O6、设计册或 manifest。设计与验收文本已由同日 OW08 同步到 F02/03/04 与
`f02-owner-decisions-20261219.md` §7（见该文件 §7.2）；正式门状态不变。

## 1. 授权的语义（实现口径）

1. **读取期不再抛错。** `payload_row()` 把 `RT_TRACE_LOST a=2 b=<lost> c=<saturated>`
   作为普通事件返回，`decode()` / `capture.serial_read()` 不再在遇到 loss 时立即
   中止。失败判定集中在 `check()`（capture 仍经 `judge_guest_contract` 包装）。
2. **仅 periodic 的有界 loss 可被容忍。** 每条 loss 必须满足
   `a == 2`（RT owner）、`1 <= b <= TRACE_LOSS_BOUND == 192`（与
   `signed_business/realtime.rs` 的 `RECORDS=192` 一致）、`c == 0`（未饱和），且
   按记录顺序 `b` 非递减。budget case 的任何 loss、`b==0`、`b>192`、`c==1`、
   owner 错误或计数回退都抛 `TraceLossFailure("bounded real-time trace overflow")`，
   O3 分类仍为 `TRACE_LOSS`。
3. **loss 之后重新建立证据链。** 一条 loss 把 RT 作业状态清零：
   `current=None`、`expected_release=None`、`completed/cpu/response` 清空。
   之后到达的 `RT_SETTLE` / `RT_COMPLETE` 视为被丢失作业的残留并跳过；直到
   最后一个 loss 之后的**下一个 `RT_RELEASE`** 才重新同步。重同步 release 必须
   落在周期网格上（`b >= anchor` 且 `(b - anchor) % PERIOD_NS == 0`），并且晚于
   loss 前最后观测到的 release。其后仍按原有严格规则验证
   `RT_RELEASE → RT_SETTLE* → RT_COMPLETE → expected_release` 链、每次 settle 的
   `0 < b <= NATIVE_TURN_NS` 与累计 `c <= BUDGET_NS`、以及 timely completion。
4. **最小 3 个完整闭合作业，且全部在最后一次 loss 之后。** PASS 要求
   `completed_jobs == len(completed) >= MINIMUM_JOBS(3)`，`completed` 只包含
   最后一次 loss 之后从重同步 release 起完整闭合的作业；此前完成的作业不计入。
   末尾必须 `current is None`：第 4 个未闭合 `RT_RELEASE`、或 loss 后未闭合的
   作业都失败。STOP / TAIL 在 periodic case 仍按原错误文本失败（不是被容忍的 loss）。
5. **就绪与停止边界配合。** `periodic_capture_ready()` 不再把 loss 当 terminal：
   最后一次 loss 之后必须从下一个 `RT_RELEASE` 起出现 `>=3` 个 `RT_COMPLETE`，
   且 post-anchor 的普通 progress 样本仍 `>=3`；被丢失作业的残留 `RT_COMPLETE`
   不作为就绪依据。`periodic_job_boundary()` 在 loss 之后只有当“下一个
   `RT_RELEASE` 起的链已经 `RT_COMPLETE` 闭合”才返回真，否则继续 resume；
   `stop_periodic_observation()` 在越界/残留场景保持原 deadline fail-closed，并在
   停止循环中同时要求 readiness 与 boundary（重新 resume 期间若出现新 loss，
   必须再次等到 loss 后 3 个完整闭合作业）。
6. **结构化 PASS 证据。** `check()` 的 PASS verdict 新增
   `trace_loss: {observed, lost, bound, reports, last_loss_position,
   resync_release_ns, tolerated}`；无 loss 时为
   `{observed:false, lost:0, bound:192, reports:0, last_loss_position:null,
   resync_release_ns:null, tolerated:false}`，其它旧字段不变。`replay()` 复用同一
   `check()`，语义一致。`execution_plan()` 追加冻结的 `trace_loss_bound: 192`。
7. **失败类型。** 越界/饱和/budget loss 及“有界 loss 后没有满足最小闭合链”的
   失败均为 `TraceLossFailure`，错误文本保留原 `bounded real-time trace overflow`
   前缀（后两者追加具体原因后缀：`insufficient complete periodic jobs after the
   last loss` / `periodic trace does not end at a completed job boundary`），
   O3 `failure_class` 仍为 `TRACE_LOSS`。STOP、TAIL、任何 `FAILURE_ROWS`、
   `V020_SIGNED_REPORT_LOSS`、`SECURE_DEGRADED` 等证据不受本策略影响，保持原有
   fail-closed 文本/分类。

## 2. 改动

- `tools/verify_v0303_realtime_default.py`
  - 新增 `TRACE_LOSS_BOUND = 192`（:49）；
  - `payload_row()` 不再在 `RT_TRACE_LOST` 上抛错（loss 作为事件保留）；
  - `periodic_capture_ready()`（:290）与 `periodic_job_boundary()`（:331）按上述
    loss 重同步/最小闭合语义计算；`stop_periodic_observation()`（:356）同时要求
    readiness 与 boundary；
  - `check()`（:402）增加 loss 记录契约校验、loss 后状态重置/残留跳过/网格重同步、
    后段严格链校验、post-loss 最小 3 作业与 `trace_loss` 结构化返回；
  - `execution_plan()` 增加 `trace_loss_bound`（:1347）。
- `tests/host/test_v0303_realtime_default.py`
  - 新增 `BoundedTraceLossTests`：正例（bounded loss → 3 个完整闭合作业 PASS 且记录
    loss；多重 loss 计数非递减；192 边界）、负例（loss 后 <3 作业、未闭合、第 4 个
    未闭合 RELEASE、STOP/TAIL、越界 `b>192`、饱和 `c=1`、`b=0`、owner 错误、计数
    回退、budget loss、重同步不在周期网格/回退到旧 release、重同步后 settle 预算
    违例）、readiness/boundary 交互、`replay` 同语义、`execution_plan` 字段；
  - 更新旧严格 loss 用例：`decode` 保留 loss 不再抛错；trailing loss 现在是
    `TraceLossFailure`（post-loss 不足 3 个）；partial `RT_TRACE_LOST` 不再被当作
    terminal，`stop_periodic_observation` 会持续 resume 到原 deadline 并 fail-closed
    （raw bytes 不裁剪不重写）；
  - 新增 stop/resume 正例：bounded loss 后 resume 到 loss 后 3 个闭合作业 PASS；
    停止循环中遇到新 loss 时需重新等到 3 个 post-loss 闭合作业；
  - `capture()` 测试 harness 的脚本化 QMP 现在记录合法 transcript（ringbuf/stop/
    query-status/query-cpus-fast），新增 bounded-loss capture PASS、budget loss
    capture `TRACE_LOSS`、越界 loss capture `TRACE_LOSS` 三个用例。
    `capture()` 现在接受 `control_plane` / `case` 参数。
- `tests/host/test_f02_rt_default_capture_replay.py`
  - 完整冻结 capture 现在 `decode()` 成功并保留真实 loss，随后 `check()` 因
    loss 后无闭合作业失败（`TraceLossFailure` / `TRACE_LOSS`）；
  - 新增用真实 raw 序列重建的正/负例：att4 去掉 trailing 未闭合 release 后把 loss
    移到 3 个闭合作业之前 → PASS 且 `completed_jobs=3`、`trace_loss.lost=3`；
    放到第 1 个 complete 之后只剩 2 个 post-loss 闭合作业 → FAIL；att2 有 10 个
    闭合完整作业 → loss 提前后 `completed_jobs=10`（pre-loss 不计入）；
  - partial/completed terminal marker 回归保留，loss marker 的失败文本更新为新
    `insufficient complete periodic jobs`（仍是 `TraceLossFailure`）。
- 本报告。

## 3. 测试 / 命令 / 结果

以下均在上述工作树执行，工作目录即 worktree 根。

| 命令 | 退出码 | 结果摘要 |
| --- | --- | --- |
| `git cyx-run env PYTHONPATH=tools:tests/host:. python3 -B -m unittest tests.host.test_v0303_realtime_default tests.host.test_f02_rt_default_capture_replay` | 0 | Ran 76 tests — OK（基线 60；新增/改写 16 个用例） |
| `git cyx-run env PYTHONPATH=tools:tests/host:. python3 -B -m unittest tests.host.test_f02_startup_decision_budget tests.host.test_realtime_parallel_ci tests.host.test_f02_startup_debits tests.host.test_realtime_catalog_inputs tests.host.test_realtime_publication tests.host.test_realtime_worker_settlement` | 0 | Ran 53 tests — OK |
| `git cyx-run env PYTHONPATH=tools:tests/host:. python3 -B -m unittest tests.host.test_realtime_observation` | 0 | Ran 2 tests — OK（含 kernel RT observation harness 17 passed） |
| `git cyx-run cargo fmt --all -- --check` | 0 | 无 Rust 改动；格式检查通过 |
| `git diff --check` | 0 | 无 whitespace error |

说明：本 lane 只改 Python verifier/tests + 报告，未改 Rust，故未重跑 `cargo test` /
QEMU / native。未运行项见 §5。

## 4. 关键取舍与残余

- **旧失败 capture 仍未 PASS（有意）**：a4 att2（loss 前已 10 complete）与 att4
  （loss 前 3 complete）的完整冻结串在 loss 之后都没有闭合作业，按“先前 completed
  不计入”要求仍失败，只是错误文本从统一的 `bounded real-time trace overflow` 变为
  带原因的 `TraceLossFailure`（仍为 `TRACE_LOSS`）。把 loss 前移、且 loss 后保留
  ≥3 个完整闭合作业的重建序列才 PASS 并记录 `trace_loss`。
- **loss 后无 closure 时 capture 走原 deadline**：loss 不再是 terminal evidence，
  若 loss 之后 guest 不再给出可闭合的 3 个作业，capture 会等到原 90s deadline
  （`TIMEOUT_INCONCLUSIVE`）而不是立刻判 `TRACE_LOSS`；越界/饱和/budget loss 仍可在
  `check()` 时立即以 `TRACE_LOSS` 失败（越界 loss 发生较早且后续有 3 个闭合作业时
  capture 会停止并判 `TRACE_LOSS`）。这是“loss 不是 terminal、deadline 仍 fail closed”
  的直接结果。
- **post-loss 最小链仅对 periodic 生效**；budget case 任何 loss 仍旧严格失败。
  没有修改 `RECORDS`、`TIMEOUT_SECONDS`、预算阈值、trace 事件/帧格式或 guest。
- **设计同步（OW08）**：F02 `:149`、03 RT-T36 后续修订注、04 “后续 owner 修订（OW05–OW07）”
  与 owner 记录 §7 已同步本有界 trace-loss 语义，并保留旧 e8 严格裁决为历史；见
  `f02-owner-decisions-20261219.md` §7.2。设计册/manifest 的变动仅在 OW08 提交，本 lane
  未改；正式门仍为 `Proposed` / `G0 REVIEW_PENDING` / `G1 NOT_READY` / 正式门 `NOT_RUN`。
- **未运行**：QEMU/native RT trial、GitHub Actions 重跑、cargo 全量测试。设计
  consolidated/self-test 与 design_archive 检查由同日 OW08 执行（见
  `f02-owner-decisions-20261219.md` §7.3）。本报告不宣称任何 native/门状态通过。
