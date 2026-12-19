# F02 OW07：有界 RT trace loss 不覆盖已完成后段调度事实

日期：2026-12-19。工作树 `work-v0303-f02-ow07-bounded-loss`（任务 `task-46`），
分支同名，起点 `16f42208eee4787d350ff7b15bcc1694310976d4`。依据
`CyxiaOS_问题诊断_20261219T051006229Z.md` §6 P1#7 的 owner 授权实施：让
`RT_TRACE_LOST` 不再在读取时中止 capture，并在有界、可重同步的条件下依据保留的
完整调度链判定 PASS。

**Follow-up 提交**：`2399fbbf0e7944858086092549ef3d52d823d38b`（本树
`work-v0303-f02-ow09-design-loss-followup` 起点）与
`3a8c9c4ef8f3968fa8e8de3b623fe2d50facf8ee`（源分支
`work-v0303-f02-ow07-bounded-loss`，父 `2d861292`）；二者为同一修订。OW09 已将
最终语义同步到设计册/验收文本（见 §4 与
[owner 决策记录](f02-owner-decisions-20261219.md) §7.4–§7.5）。

**owner 后续修订（本文件已按最终口径更新）**：第一版实现把每条 loss 当作
“重置 RT 作业并丢弃此前 completed”，native run `50485240118`（候选
`805d0210`）的 `periodic-on` 因 7 个 `RT_COMPLETE` 与 30 条 `RT_TRACE_LOST`
（累计 `b` 7→540）交错而超时（`TIMEOUT_INCONCLUSIVE`）。owner 确认 loss marker
**不得重置 completed 或当前链**：完整 RELEASE/SETTLE/COMPLETE 链应跨 loss 校验，
只有链确实出现 gap/mismatch 才从下一个有效 `RT_RELEASE` 重同步，并保留已经完成
的有效作业。本文件与代码/测试均为修订后的最终语义；设计册/验收文本已由 OW09
同步到 F02:149、03 后续修订注、04 O4 行与 `f02-owner-decisions-20261219.md` §7.4；第一版口径与原设计文本
保留为历史，不篡改、不改判。

本工作只改 verifier 与 host 回归/夹具/报告；不改 guest、`RECORDS=192`、
`TIMEOUT_SECONDS=90`、O1/O2/O5/O6、设计册或 manifest。正式门状态不变。

## 1. 最终语义（实现口径）

1. **读取期不再抛错。** `payload_row()` 把
   `RT_TRACE_LOST a=2 b=<lost> c=<saturated>` 作为普通事件返回，
   `decode()` / `capture.serial_read()` 不再在遇到 loss 时立即中止；失败判定集中
   在 `check()`（capture 仍经 `judge_guest_contract` 包装）。
2. **仅 periodic 的有界累计 loss 可被容忍。** 每条 loss 必须满足：
   `a == 2`（RT owner）、`1 <= b <= TRACE_LOSS_BOUND == 4096`、`c == 0`（未饱和），
   且按记录顺序 `b` 非递减。budget case 的任何 loss、`b==0`、`b>4096`、`c==1`、
   owner 错误或计数回退都抛 `TraceLossFailure("bounded real-time trace overflow")`，
   O3 分类仍为 `TRACE_LOSS`。
   - 为什么不是 192：`b` 是“环满期间被抑制的 push 次数”的**累计**值，不是环容量
     `RECORDS=192`。真实保留 artifact（run 50485240118）在链完整的情况下累计
     `b` 已达 **540**（30 条 loss，逐条 7,22,…,540）。192 会误拒完整证据；4096
     覆盖观测值约 7.6×余量并保持有限、fail-closed 的累计上限（饱和 `c=1` 仍
     单独拒绝）。`RECORDS=192` 不变，测试仍 pin 该常量。
3. **loss 不重置状态。** `RT_TRACE_LOST` 只记录证据（`observed/lost/reports/
   last_loss_position`），不清空 `completed/cpu/response`，不关闭 `current`，
   不改变 `expected_release`。在 loss 交错穿插时仍按原规则逐条校验
   `RT_RELEASE → RT_SETTLE* → RT_COMPLETE → expected_release` 链（settle 4ms
   上限、累计 ≤30ms、timely completion 等），通过校验的 completed 作业继续累计。
4. **只有 loss 后的实际 gap/mismatch 才重同步。** 若某条链校验失败且此前
   出现过 loss（`loss_seen` 为 sticky：loss 报告可能覆盖消费者前方已产生但被
   抑制的 push，故其后 mismatch 仍可归因于 loss），当前在飞作业视为损坏并被
   放弃：`current=None`、`expected_release=None`，跳过后续
   `RT_SETTLE`/`RT_COMPLETE` 残留，直到下一个 `RT_RELEASE`；该 release 必须
   落在周期网格、晚于此前最后 release 且 `c==b+DEADLINE_NS` 才重同步，随后按
   同样严格规则继续校验。`resyncs` 记录每次重同步的
   `{position, release_ns, lost}`。**已经完成的有效作业保留**（不清空
   completed）。若此前没有任何 loss，同样的 mismatch 仍是原严格错误
   （如 `actual CPU does not reconcile with job budget`）。
5. **不改的严格失败。** `RT_STOP` / `RT_TAIL` 永远不会被当作可重同步 gap：
   periodic 中仍以原错误文本失败；`FAILURE_ROWS`（resident overrun/fault/
   deadline/coord/role/exit、SMP error）、`V020_SIGNED_REPORT_LOSS`、
   `SECURE_DEGRADED` 等仍由原路径 fail-closed；budget 用例任何 loss 仍
   `TraceLossFailure`。
6. **PASS 门槛。** `completed_jobs == len(completed) >= MINIMUM_JOBS(3)`，且
   末尾 `current is None`（第 4 个未闭合 `RT_RELEASE`、未闭合 job 仍 FAIL）。
   completed 为跨 loss 校验通过后保留的全部有效闭合作业（不再要求全部在最后
   loss 之后）；损坏后重同步的作业也可计入。progress 仍为 post-anchor ≥3 且
   单调/真实推进。
7. **就绪/边界与停止。** `periodic_rt_chain(events, anchor, strict=...)` 为
   `check`/`periodic_capture_ready`/`periodic_job_boundary` 共用：
   - `periodic_capture_ready`：loss 非 terminal；`len(completed) >= 3` 且
     post-anchor progress 足够；loss 只是证据、不清空 completed；gap 后仅放弃
     损坏的在飞作业，已完成的仍计数；STOP/TAIL 仍立即选边界。
   - `periodic_job_boundary`：`current is None` 即闭合（含 awaiting-resync 的
     已放弃状态）；合法的 trailing RELEASE/SETTLE 仍保持 open，直到 COMPLETE。
   - `stop_periodic_observation`：同时要求 boundary 与 readiness，并沿用原
     deadline；loss 后 gap 期间持续 resume 到下一有效 release 重同步并闭合；
     deadline 到期仍 `TimeoutError` fail-closed。原始字节永不裁剪/重写。
8. **结构化 PASS 证据。** PASS verdict 的 `trace_loss`：
   `{observed, lost, bound:4096, reports, last_loss_position, resyncs,
   resync_release_ns, tolerated}`；无 loss 时
   `observed:false, lost:0, bound:4096, reports:0, last_loss_position:null,
   resyncs:[], resync_release_ns:null, tolerated:false`，其它旧字段不变。
   `resync_release_ns` 为**首次实际 gap 重同步**的 release（无 gap 重同步时为
   null）；`resyncs` 列出所有重同步。`replay()` 复用同一 `check()`；
   `execution_plan()` 追加 `trace_loss_bound: 4096`。
9. **失败类型。** 越界/饱和/budget loss 及“有 loss 但最终没有足够有效闭合
   作业/末尾仍有未闭合 job”的失败均为 `TraceLossFailure`，错误文本以原
   `bounded real-time trace overflow` 为前缀（后两者追加原因后缀
   `: insufficient complete periodic jobs` /
   `: periodic trace does not end at a completed job boundary`），O3 分类仍为
   `TRACE_LOSS`。无 loss 的同名校验仍为原 `ValueError` 文本。

## 2. 改动

- `tools/verify_v0303_realtime_default.py`
  - `TRACE_LOSS_BOUND = 4096`（:53；与 `RECORDS=192` 解耦并注明累计计数理由）；
  - 新增共用 `periodic_rt_chain(events, anchor, *, strict)`（:294）：跨 loss 的
    严格链校验、loss 后 gap 的放弃/跳过/`RT_RELEASE` 重同步、completed 保留；
  - `periodic_capture_ready`（:426）与 `periodic_job_boundary`（:453）改用该
    walk；`stop_periodic_observation`（:478）同时要求 boundary/readiness 并保持
    原 deadline；
  - `check()`（:526）：periodic 走 `periodic_rt_chain`，budget 保持原 STOP/TAIL
    严格状态机；loss 记录契约校验、结构化 `trace_loss`（含 `resyncs`）、
    gap 重同步后失败类型/原文本；
  - `execution_plan()` 的 `trace_loss_bound` 变为 4096（:1459）。
- `tests/host/test_v0303_realtime_default.py`
  - `BoundedTraceLossTests` 按最终语义重写：loss 不重置 3 个 completed（含 loss
    在锚点后/3 作业后/多处）、loss 不能补足缺失作业（只有 2 个 completed 仍
    FAIL）、未闭合/第 4 个未闭合 release/STOP/TAIL FAIL、越界 `b>4096`/饱和
    `c=1`/`b=0`/owner 错误/计数回退 FAIL、budget loss FAIL、gap 重同步保留
    completed（4 作业缺 1 个 settle → 第 1、3、4 作业 PASS；无 loss 的同一缺口
    仍是原严格错误）、重同步 release 必须在周期网格且更晚、readiness/boundary
    与 gap 重同步交互；
  - 更新旧严格用例：`rows()+loss` / 3 作业后 loss 现在 PASS 且记录 loss；
    `test_order_and_transport_loss_are_fail_closed` 的 loss 元素换成饱和
    `c=1`；partial `RT_TRACE_LOST` 不再 terminal：resume 后 PASS 并记录 loss；
    stop/resume 的 loss 场景按“保留 completed + gap 重同步”更新；
  - capture harness：bounded loss capture PASS、budget/越界 loss capture
    `TRACE_LOSS`；新增真实 artifact capture（脚本化 QMP）PASS completed=7。
- `tests/host/test_f02_rt_default_capture_replay.py`
  - 旧冻结 capture 仍 FAIL（末尾是 loss 后的 in-flight job，非闭合边界；错误
    文本更新为 original 前缀 + boundary 后缀）；
  - 新增 `InterleavedLossReplay`（:388）：真实 805d0210 artifact 的
    bytes/frames/计数 pin、完整交错 loss 链 PASS（completed=7、lost=540、
    reports=30、resyncs=[]）、first-ready prefix（172 frames/12725B/60 events，
    最后一个 loss b=121）PASS completed=3 且前一帧不 ready、真实缺 settle gap
    重同步（completed=6、resync at 19806424752、lost=242）与无 loss 同缺口的
    原严格错误、over-bound/saturated/owner/计数回退 FAIL；
  - loss 位置移动不再改变 completed 计数（att4 3 作业、att2 10 作业均 PASS）；
    partial loss frame 仍是不完整证据，完整 loss 追加到 passing prefix 后 PASS
    并记录 loss。
- 新增夹具 `tests/fixtures/f02-rt-default-ow8-interleaved-loss/`
  （`serial.bin` 25689B、sha256 `e73761cd…b6b6`、343 frames；`provenance.json`、
  `README.md`）。来源：run 50485240118 attempt 1，artifact source head
  `3de4ae3b`，候选 `805d0210`，kernel `8066cc56…af19`，qemu `0203e09b…18a78`。
- 本报告。

## 3. 测试 / 命令 / 结果

均在上面的工作树执行。

| 命令 | 退出码 | 结果摘要 |
| --- | --- | --- |
| `git cyx-run env PYTHONPATH=tools:tests/host:. python3 -B -m unittest tests.host.test_v0303_realtime_default tests.host.test_f02_rt_default_capture_replay` | 0 | Ran 81 tests — OK（上一版 76；新增/重写覆盖 artifact、gap 重同步、bound 4096 等） |
| `git cyx-run env PYTHONPATH=tools:tests/host:. python3 -B -m unittest tests.host.test_f02_startup_decision_budget tests.host.test_realtime_parallel_ci tests.host.test_f02_startup_debits tests.host.test_realtime_catalog_inputs tests.host.test_realtime_publication tests.host.test_realtime_worker_settlement tests.host.test_realtime_observation` | 0 | Ran 55 tests — OK（含 kernel RT observation harness） |
| `git cyx-run cargo fmt --all -- --check` | 0 | 仅 Python 改动；格式检查通过 |
| `git diff --check` | 0 | 无 whitespace error |

关键真实 artifact 结果（`check(events, "periodic", "on")`，冻结原始字节）：
`PASS`、`completed_jobs=7`、releases `17806424752,18306424752,18806424752,
19306424752,19806424752,20306424752,20806424752`、`trace_loss.lost=540`、
`reports=30`、`last_loss_position=146`、`resyncs=[]`、`tolerated=true`；
`periodic_capture_ready` 首次在 event 59（第 3 个 `RT_COMPLETE`，prefix 172
frames / 12725B / 60 events，last loss b=121）为真，该 prefix `check` PASS
completed=3。

## 4. 残余 / 未决

- **旧 run 的 timeout 保留为历史**：run 50485240118 的 `periodic-on`
  `TIMEOUT_INCONCLUSIVE` 是第一版 reset-on-loss 规则造成的（artifact 仍保留在
  `/Volumes/MacData/CyxiaOS/v0.30.3/tmp/ow8_rt_art`）；本次只改 verifier/tests，
  未改 guest/超时，新 head 需重新 native 运行确认 `periodic-on` PASS。未跑
  native/QEMU/Actions/cargo test。
- **设计文本已由 OW09 同步**：`2399fbbf` / `3a8c9c4e` 的最终语义已同步到
  F02:149、03 后续修订注、04 O4 行与 `f02-owner-decisions-20261219.md` §7.4；
  OW08 第一版文本（“最后一次 loss 后 ≥3、此前 completed 不计入、bound 192”）
  与 805d0210 的设计文本保留为历史，不篡改。manifest/SHA256SUMS 由 OW09 经
  `verify_v0303_consolidated.py --refresh` 更新（本 OW07 lane 未修改）。
- 只有 loss 后的链校验失败才重同步；`loss_seen` 为 sticky，因此出现 loss 后
  后续 mismatch 均可被放弃并重同步（只保留通过严格校验的 completed）。这是
  “after loss”口径的取舍，已写入报告；没有 loss 时所有原严格错误不变。
- `RECORDS=192` 仍是环容量，不因 bound=4096 改变；`TRACE_LOSS_BOUND`
  是累计丢失 push 上限（artifact 540 的 7.6×），不是对 90s 内丢失量的严格
  解析上界；超过 4096 仍 fail-closed。
- 未运行：QEMU/native RT trial、GitHub Actions 重跑、cargo 全量测试。设计
  consolidated/self-test 与 `design_archive.py --check` 由 OW09 在同步后执行
  （见 `f02-owner-decisions-20261219.md` §7.5）。本报告不宣称任何 native/门
  状态通过。
