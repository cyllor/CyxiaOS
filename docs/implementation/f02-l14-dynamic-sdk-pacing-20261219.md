# F02 Dynamic SDK 慢 runner 预算与观测独立诊断（L14）

- 任务：`task-14`，L14 独立诊断；只读产品源码，不修改 kernel/crates/tools。
- 工作树：`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-pacing-budget-20261219`
- 分支：`work/v0303-f02-pacing-budget-20261219`，起点 `0ae29256`
- 时间：2026-12-19（Asia/Shanghai）
- 新增确定性模型：`tests/host/test_f02_dynamic_sdk_pacing.py` + `tests/host/f02_dynamic_sdk_pacing_20261219.json`
- 本报告中的所有数字均可在该 JSON 及 `/tmp/l14-run50432094076/` 的原始工件副本中复核；没有在本机重跑 QEMU/native gate，也没有修改产品代码或超时断言。

## 0. 结论摘要

1. **最新 head 上，功能层面的动态 SDK 已经走通，剩下的是纯 deadline 超时。**
   - PR387 最新 head `fcbf724f` 的 merge-commit 工件（run `50432094076`）：标准 120s 仍 `FAIL`
     （`protected Linux process did not retire before the capture deadline`），
     但**同一棵树、同一 kernel/fixture 的 360s `diagnose` 返回 0 并 `PASS`**，
     动态 SDK 在 **191.23s** 完成，`exit_code=0`、stdout 为 `cyxiaos-sdk:7\n`、
     `read_calls=7488`、`map_calls=486`、`verified/file_read/mapped_mask=7`。
   - 对照上一 head `141aa336` 的旧 run `50431434608` 的扩展诊断
     （`/tmp/l04-run50431434608/artifact/extended-diagnostic/run.json`）：`status=FAIL`、
     `error="guest reported SECURE_DEGRADED during before_linux_retirement"`，
     `resident-fence-observation.last_accounted_wall_ns=52,804,304,752`（~52.8s），且旧 job
     的 ext360 `returncode=1`；因此 L04 的 `199144cb`（消费 unknown read-only FILE fetch）
     与 L06 集成后已消除了“停顿/降级”，**120s 失败现在是预算/吞吐问题，不是卡死**。
2. **120s 缺口 71.2s 可量化地来自两个 100ms 窗口配额阶段：**
   - **启动阶段（boot media staging）：~103.7s**。`V020_SIGNED_MEDIA_BUDGET` 记录
     1092 个 Recovery batch、实际 4.558s/8ms 配额；按 captued trace 每窗只花
     **4.49ms**（8ms − 3.5ms margin = 4.5ms 检查点）就 settle，剩余 ~3.5ms 因
     **4ms 最小 top-up 门槛**被丢弃 → 每 100ms 窗只做 ~4.5ms 的 media 工作。
   - **动态阶段（FILE fetch）：~87.5s**。第一阶段 `poll_open_execution` 全量校验
     3 个 ELF（7525 次 256B fetch），第二阶段 paged metadata/page read 7488 次，
     合计 **15013 次 fetch**；每 100ms 窗稳定只能做 ~18–20 次。`file-owner-windows`
     证据显示 **CPU3 FILE owner 的 12ms/窗预算在 12/12 个稳态窗口全部打满**
     （`owner_peak_reserved_ns=12000000`），而 peer（78ms）与 core（90ms）都有大量余量。
3. **强烈提示本轮 runner 本身更慢；不能把 120s 失败写成 F02 代码回归。**
   - 同 workload、同 aarch64 产物在 2026-12-17 run `50016609514`（`be49bcf0`，us-west-2）
     标准 120s **PASS**：`issued=15013`、`read_calls=7488`（与最新完全一致），
     media 只用 411 batches / 1.812s，boot ~41s，106.51s 进入 retirement。
   - 2026-12-18 的 pre-gapfix run `50297769878`（`33f54bdc`，westus2）在 F02 改动前
     就已出现慢 boot：1214 batches / 4.636s，boot ~106s；而 `be49bcf0...33f54bdc`
     之间 **aarch64 kernel 没有改动**（comparison 只包含 x86 文件）。
   - 同一批 8414 次 media read 的 host 观测：12-17 max read latency 95.4ms、
     `>50ms` 2261 次；12-19 max 287.8ms、`>50ms` 5642 次（约 3.0x / 2.5x）。
4. **没有一个“单行最小补丁”可高置信关闭 120s。** 确定性模型显示：
   - 候选 A（把 L06 的 media 同窗 top-up 也用于 dynamic trial 的 boot media）：约 **−30.8s**，
     总时长 ~160s，**仍 >120s**；但它是明确、局部、与现有设计一致的代码缺口。
   - 候选 B（把 signed fixture 的 FILE owner 预算 12ms→30–36ms）：动态阶段
     模型上 87.5s→~33s（含 tail），总时长 ~133–137s，**单独仍 >120s**；需 design/owner
     决定（改动的是签名 workload 预算，不是断言）。
   - A+B（30ms）：模型 ~**106s**，可落入 120s；A+B（24ms）~113s；A+B（36ms）~102s。
   - 结构性的候选 C（把 256B 读块放大，减少二次全量读取的 fetch 次数）杠杆最大但改动面大，
     不属于最小修复，仅建议立项评估。
   - 直接改 120s 超时或把扩展诊断当标准通过：**不建议**；扩展诊断明确标记
     `diagnostic_only=true, qualifies_for_standard_ci=false`。

## 1. 症状 / 范围 / 预期

### 1.1 已观察到的症状（Observed）

- Run `50432094076`（PR #387 head `fcbf724fe087e253ffad3cf1731f0230f2572632`；
  实际 checkout 的 merge commit 为 `2603197185bb3b8bf281f8837e8ae815108fd5aa`，
  tree `36a978beadf60f3d8ef937f21d9fde5f204de4f3`）：
  - job `native-cases (dynamic-sdk, trial, native-dynamic-sdk)` = `155607933127`：FAIL。
  - 标准 receipt：`timeout_seconds=120`，`status=FAIL`，
    `guest_error="protected Linux process did not retire before the capture deadline"`，
    `summary_sha256=612a4ffb4a5a79d970258cfd675ef1a4ba78449979344211916faf986d128174`，
    `guest/run.json run_sha256=cbd1e5ff6fab26eb1d0edc8efab028aa987d15b6d2c2f9f83371d15dbadf04b5`
    （两条哈希与 extended context 中登记的原始标准试验哈希一致）。
  - `qemu_exit=0`，是 host 侧 120s 轮询 deadline 触发（`v0303_linux_process_fixture.py:1348`），
    不是 SECURE_DEGRADED。
  - 120s 停止快照：`last_report.state=1`、`syscalls=0`、`faults=0`、`exit_code=u64::MAX`。
- 同 run 的扩展诊断 job `dynamic-sdk` = `155610476542`：
  - `EXTENDED_DIAGNOSTIC_CONTEXT.returncode=0`（[job.log:3199](/tmp/l14-run50432094076/job.log#L3199)），
    `diagnostic_run_sha256=63064919de634a7e82312b7f71050222bfb972776040dfb7c154a8db4389bfb6`，
    实际 `extended-diagnostic/run.json` 的 sha256 与之相等。
  - `status=PASS`、`qemu_exit=0`、`diagnostic_only=true`、`qualifies_for_standard_ci=false`、
    `timeout_seconds=360.0`。
  - `diagnostic.finished_ns=191229800016`（191.23s）；
    `application-observation.first.time.start_ns=191231150944`，latest end `191234089856`。

### 1.2 预期行为（Expected）

- 标准 CI 需在 `timeout_seconds=120` 内看到保护 report `state=4`，并满足 dynamic SDK
  verify 条件（`phase=4`、三个 mask 均 7、`exit_code=0`、stdout 14B、`live_fds=0` 等）。
- `timeout` 是 host 采样的硬 deadline；`extended-diagnostic` 明确不能替代标准通过。
- 本任务不重跑 native（没有本机 QEMU/Linux 输入），结论是证据重放与候选补丁分析，不是“已修复”。

## 2. 证据与复现

### 2.1 采集方式（只读）

```bash
# 最新 run 的 job log（205,964 bytes）
gh api repos/cyllor/CyxiaOS/actions/jobs/155607933127/logs > /tmp/l14-run50432094076/job.log

# 最新 run artifact（49,807,491 bytes；digest 见下）按 HTTP Range 只取所需 entry
# artifact id 17286557791, name native-dynamic-sdk-2603197185bb3b8bf281f8837e8ae815108fd5aa-1
# 提取：trial/guest/run.json、trial/summary.json、trial/guest/serial.txt、
#       trial/guest/failure-cpu0-budget-trace.bin、extended-diagnostic/* 等
```

- 完整 artifact：`17286557791`，`sha256:43f90517596bd86b1401b131d4ca4554ffa749b90fa80cbe9622bb160f94c6b0`。
- 派生 fixture（已提交，含全部被引用数字）：`tests/host/f02_dynamic_sdk_pacing_20261219.json`。
- 本机原始副本（未提交）：`/tmp/l14-run50432094076/`；其中关键文件的哈希已写入 fixture。
- 确定性模型测试：

  ```bash
  cd /Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-pacing-budget-20261219
  python3 -B -m unittest tests.host.test_f02_dynamic_sdk_pacing -v   # 6/6 OK（本轮实测）
  ```

### 2.2 关键证据表（均为 Observed）

| 量 | 标准 120s（最新 run） | 扩展 360s（最新 run） | 通过基线 12-17 |
|---|---|---|---|
| status | FAIL | **PASS** | PASS |
| `timeout_seconds` | 120 | 360（diagnostic only） | 120 |
| 结束时刻 | 120.0s（deadline） | `finished_ns=191.2298s` | retirement 106.508s |
| dynamic `phase` / masks | 1 / 3,3,0 | 4 / 7,7,7 | 4 / 7,7,7 |
| `read_calls` / `map_calls` | 0 / 0 | 7488 / 486 | 7488 / 486 |
| FILE custody `issued/admitted/completed/acks` | 2940 / 2939 / 2939 / 2939 | 15013 / 15013 / 15013 / 15013 | 15013（完成） |
| `verified_bytes` | 752,112 | 0（成功路径不复采集） | — |
| media batches / used | 1092 / 4,558,241,441 ns | 1008 / 4,517,354,730 ns | 411 / 1,811,837,722 ns |
| media `reads/writes/flushes` | 8414 / 6 / 2 | —（同 kernel/fixture） | 8414 / 6 / 2 |
| media max read latency | 287,798 µs | — | 95,376 µs |
| media `>50ms` reads | 5642 | — | 2261 |
| 第一个 progress window | 1074 | 1065 | 434 |
| 最后一个 progress window | 1187 | 1909 | ~1062 |

> 证据来源（绝对路径）：标准 `run.json` 为 `/tmp/l14-run50432094076/art/trial/guest/run.json`；
> 扩展为 `/tmp/l14-run50432094076/art/extended-diagnostic/run.json`；
> 串口为相应 `serial.txt`；通过基线为 `/tmp/l14-run50432094076/pass_art/trial/guest/run.json`。
> 标准/扩展 `run.json` 的 sha256 分别等于 fixture 的 `guest_run_sha256` / `extended.run_sha256`，
> 并与 `extended-diagnostic-context.json` 的 `original_run_sha256` / `diagnostic_run_sha256` 一致。

### 2.3 计数自洽性：15013 = 7525 次校验读 + 7488 次运行期读

三个 ELF component 大小（`tools/native_dynamic_sdk_fixture.py:153-163`）：
image 8048B、loader 201344B、libc 1716616B；`MAX_READ=256`（`tools/native_dynamic_sdk_fixture.py:60`），
`READ_BYTES=256`（`crates/posix/src/executable/paged.rs:26`）。

- ceil 分块数：`ceil(8048/256)=32`，`ceil(201344/256)=787`，`ceil(1716616/256)=6706`；
  **校验阶段共 7525 次 fetch**。
- 120s 快照：`verified_bytes=752112 = 8048 + 201344 + 2120*256`；
  已完成 `32+787+2120=2939` 次，另有 1 次在飞（`issued=2940, fetching=1`）。
  即 phase 1 正在读 libc 的第 2120/6706 块（31.6%）。
- 成功终态：运行期 `read_calls=7488`；`7525 + 7488 = 15013 = issued`。
  这是两遍完整读取（先 `poll_open_execution` 校验，再 paged metadata/page 读）的成本，不是重试风暴。

## 3. 时间线（Observed，除注明外）

- `t≈0.5s`：media staging 开始（budget trace 第 36 行，`wall=511,710,032 ns`）。
- `t=0.0–~54.2s`：捕获到的 CPU0 trace 前缀（4096 行，`header[7]=36`、`header[8]=4096`）
  全部是 startup media Recovery；trace 在 ~54.2s 填满后不再记录（`complete=true` 只表示前缀完整）。
- `t≈103.7s`：标准 run 的第一个 CPU3 FILE owner 窗口 `window=1037`
  （`read_contexts=1`，`file-owner-windows.closed[0]`）；动态 FILE 活动由此开始。
  `V020_SIGNED_MEDIA_BUDGET a=1092 b=4558241441` 说明此前约 1092 个 Recovery batch 的 media staging。
- `t≈107.4s`：标准 run 首次 `V020_SIGNED_RESIDENT_PROGRESS a=1074`；此后进度每 ~1.2s 上报一次，
  直到 `a=1187`。
- `t=120.0s`：host deadline 到；此时标准 run 停在 phase 1（verify 3/7），
  FILE owner 开放窗口 `window=1199`，`read_contexts=2940`（`2940/163 windows=18.04 次/窗`）。
- 扩展 run：`t≈106.5s` 首次 progress `a=1065`；`t≈190.9s` 最后 progress `a=1909`；
  `t=191.23s` 完成（`diagnostic.finished_ns`），retirement 记录 `191.231–191.234s`。
- 模型闭合：从 120s 起剩余 `15013−2940=12073` 次 fetch；按 18.04 次/窗需 669.4 窗 = 66.9s
  → 预测 186.9s；实际 191.23s，**残差 4.3s 可归为退休/诊断收尾**。即扩展 run 没有后半程加速，
  而是同一速率持续到完成；120s 时只是进度 39.3%（2940/15013）。

## 4. 根因分析（区分机制、触发条件与贡献因素）

### 4.1 启动 media staging：每窗只花 4.5/8ms，且 dynamic trial 构建拿不到同窗 top-up

**观察**

- 标准 run `V020_SIGNED_MEDIA_BUDGET a=1092 b=4558241441 c=8000000`：
  1092 个 batch 只消耗 4.558s CPU0 Recovery 时间（平均 4.17ms/batch），
  分布于约 103.7s 墙钟 → 约 4.4% 的窗口占空比。
- 对 `failure-cpu0-budget-trace.bin` 的逐窗重放（只用窗口 19..542、524 个完整样本）：
  - 每窗一个 Recovery grant，实际 CPU 均值 **4.4901ms**，519/524 个落在 4.5–4.6ms；
    最大值 4.8899ms，从未到 8ms 配额。
  - 这对应 `next_operation` 的 CPU 检查点：`elapsed < reserved(8ms) − margin(3.5ms)`。
    `MEDIA_OPERATION_MARGIN_NS=3.5ms`（`signed_resident.rs:207`），
    `operation_margin_ns` 在 boot media 设为该值（`signed_resident.rs:4374`）。
  - 剩余 `8 − 4.5 = 3.5ms` **小于** `MIN_FILE_RECOVERY_NS=4ms`（`signed_resident.rs:218`），
    所以 dynamic FILE 的 `try_reserve_runtime_recovery`（`signed_resident.rs:1269`）即使被调用也拒绝；
    而 `settle_batch()` 之后的 top-up 分支：
    - `media_partial`（`signed_resident.rs:1581-1589`）和
      `try_reserve_media_recovery`（`signed_resident.rs:1606-1625`，`1269` 之后的 `1306`）
      都被 `not(all(cyxia_file_read_client, feature="v0303-dynamic-runtime-trial"))` **整构建排除**。
    - dynamic 分支（`signed_resident.rs:1629-1644`）要求 `can_continue`，而 CPU 受限 split 时
      `can_continue=false`，所以根本不会尝试 top-up。
  - 结论：**dynamic trial 构建的 boot media 阶段丢失了 L06 给非 dynamic 媒体加的“同窗剩余
    Recovery 额度 top-up”**（`2c7127db`，其 586→420 窗的重放见
    `tests/host/test_f02_media_recovery_headroom.py`）。
- 对照 12-17 通过 run：media 只用 411 batches / 1.812s，boot ~41s；
  同 8414 次读、同一读队列计数（16842/16842），区别是 host 读延迟与每次 batch 的读数量。

**重放估计（Model，不是实测收益）**

- 把 L06 的同窗 top-up 规则套到捕获的首轮 actual（`mean capacity=6.2551ms/window`）：
  - 标准 run：`4.558s / 6.2551ms ≈ 728.7` 窗 → 对比当前 1092 batches / 1037 窗，
    **约省 30.8s**（相对 batch 数 36.3s）；extended：`722.2` 窗，约省 31.5s。
  - 单靠 A：总时长模型 ≈ `72.9 + 87.5 = 160.4s`，**仍 >120s**。
- 反例/风险：top-up 会额外引入 gap 采样与 settle；由 trace 估算每窗非 grant 的 Coordination
  类 gap 均值 0.109ms、最大 1.04ms（limit 2ms），余量不大但存在；必须在 native 里确认无
  `V020_SIGNED_RESIDENT_COORD_OVERRUN`。此外 A 只改 boot 侧，对 87.5s 动态阶段无直接收益。

### 4.2 动态 FILE fetch：CPU3 owner 的 12ms/窗预算被打满

**观察**

- `file-owner-windows.header`：`core_limit_ns=90,000,000`、`owner_limit_ns=12,000,000`、
  owner id 12（`FILE_SERVICE_ROLE`）、CPU 3；`closed=16`、`omitted=146`，
  `read_contexts=2940`，`last_finish_ns=119,981,289,232`。
- 12 个稳态 closed window（`read_contexts>=10`，落在窗口 1039–1052）：
  - **12/12** `owner_peak_reserved_ns == 12,000,000`（owner 预算上限被钉死）；
  - `owner_charged_ns` = 11.01–11.16ms；`read_contexts` = 17–21（均值 19.33）；
  - peer peak 仅 14.30–25.88ms（`<78ms` 余量），core peak 25.33–37.01ms（`<90ms` 余量）。
- per-read 成本（12 个稳态窗口合计）：owner **0.5726ms/次**，peer **0.9116ms/次**。
  owner 预算 `12ms / 0.5726ms ≈ 21 次/窗` 与观测 19.33 次/窗一致 → owner 预算就是速率瓶颈。
- 该 12ms 来自签名 fixture 常量：`OWNER_BUDGET_NS=12_000_000`
  （`tools/native_dynamic_sdk_fixture.py:68`），由 `file_owner.rs:152` 作为 `ThreadSpec.budget_ns`
  交给 scheduler；`file_owner_budget.rs:281` 把其解释为 owner/peer 的 `[12ms, 78ms]` 划分。
- 120s 时仅完成 2939/7525 次校验 fetch：phase 1 停在 libc 的 31.6%；
  整个动态阶段 15013 次 fetch、按 ~18 次/窗需 ~832 窗 = 83.2s，加上收尾 ≈87.5s。

**重放估计（Model）**

- 在 per-read 成本不变的假设下，提升 owner 预算（peer 拿 `90ms − owner_limit`）：
  - 30ms：`min(30/0.5726, 60/0.9116)=52.4` 次/窗 → 动态约 28.7s（+4.3s 收尾 ≈33.0s）。
  - 36ms：59.2 次/窗 → 动态约 25.3s。
  - 24ms：41.9 次/窗 → 动态约 35.8s。
  - 40ms 以上受 peer 侧限制（~55 次/窗），并非越高越好；30–36ms 是模型最优点附近。
- 单靠 B(30ms)：`103.7 + 33.0 ≈ 136.7s`，**仍 >120s**；需与 A 组合。
- 反例/限制：per-read CPU 成本按常数外推；owner 预算上限只是 `file_owner.rs:66` 的范围校验
  （`MAX_SLICE_NS..=CPU_BUDGET_NS−MAX_SLICE_NS`），改它同时改变签名 grant 与 fixture 输入/
  回执哈希，属于 workload 资源策略变更，**不是** code bug 修复；需 design/owner 批准。
  此外 peer 的每次读 15–16 个 turn 的桥接开销是否会随预算线性，未经实测。

### 4.3 环境/runner 慢：强贡献因素（不能写成代码回归）

- 12-17 `be49bcf0` run（us-west-2）同 workload、同 15013 issued、同 7488 read_calls、
  同 8414 media reads，120s 内 PASS（106.51s retirement）。
- 12-18 `33f54bdc`（westus2）pre-gapfix run，aarch64 kernel 与 12-17 相同，
  已出现 1214 batches / 4.636s 的慢 boot、max read latency 296.3ms、slow 5703 次；12-19 最新为
  1092 batches、287.8ms、5642 次。12-17 则是 411 batches、95.4ms、2261 次。
- 不只是 I/O：`V020_SIGNED_RESIDENT_RECOVERY a=1`（早期的一个 startup 步骤）在 12-17 是
  0.617ms，在 12-19 是 0.917ms（约 1.5x）；boot 的 `used` 1.812s→4.558s（2.5x）。
  全局 CPU/IO 都变慢，说明是 runner 性能/争用差异（不同 region 的 runner 池），
  不是某一个 PR 改动。
- 12-17 基线只比 120s 少 ~13.5s；12-19 慢 runner 把 boot 和动态阶段同时拉长到 191s。
  **触发条件 = 慢 runner（I/O 3x、CPU 1.5–2.5x）+ 本 workload 的窗口配额占空比本来就低。**

### 4.4 已排除/非主导项

- **控制面协调**：`CYXIA_CONTROL_PLANE a=0 b=0 c=1`、`control_plane="off"`；无控制面开销。
- **Console quota**：标准/扩展 serial 的 progress 各 ~67 条（每 ~1.2–1.8s），
  每窗 owner/Recovery 主要耗时并不在 UART；`be30a0c0` 的 console headroom 改动只保证
  不产生 COORD_OVERRUN，不解释 2.5x boot 变慢（pre-gapfix 尚无此改动，同样慢）。
- **L04 的 durable ExecutionPages Unknown**：否证——extended PASS 且 counts 自洽；
  120s 快照仍在 phase 1，不是 unknown/卡死。
- **检查点 3.5ms margin / 8ms quota 本身**：它们是既有契约（L06 保持 8ms/2ms/3.5ms 不变）；
  问题在 dynamic trial 构建不能复用同窗剩余额度，以及 FILE owner 的 12ms 占空比。
- **401/403 权限、工件身份错误**：artifact digest、job/head/source/tree、summary/run/serial
  哈希和 extended context 全部核对一致；extended 的 `diagnostic_run_sha256` 与本地 sha256 一致。

## 5. 建议的下一步（按优先级）

> 下面是给 lead/owner 的决策输入；L14 未改任何产品源码，以下收益均为确定性/解析重放估计，
> 需要在实现 worktree 上落地后以 native rerun 验证。

### P1（局部代码缺口，建议先做）— dynamic trial 的 boot media 复用同窗 top-up

- 文件/行：
  - `kernel/src/arch/aarch64/production/signed_resident.rs:1581-1584`（`media_partial` 的 cfg）
  - `kernel/src/arch/aarch64/production/signed_resident.rs:1606-1625`（`try_reserve_media_recovery` 分支）
  - 相关：`signed_resident.rs:1269`/`1306`（两个 `try_reserve_*`）、`1663-1672`（`checkpoint_io`）。
- 最小改法：把 boot media 的 `media_partial` / `try_reserve_media_recovery` 选择条件从
  “构建不含 dynamic-runtime-trial”改为运行期特征 `operation_margin_ns == MEDIA_OPERATION_MARGIN_NS`
  （boot media 是唯一在 `signed_resident.rs:4374` 设置该 margin 的路径；dynamic FILE 运行时
  `operation_margin_ns` 为 `STARTUP_OPERATION_MARGIN_NS=2ms`，仍走 `try_reserve_runtime_recovery`）。
  保留 `RECOVERY_NS=8ms`、2ms coordination、3.5ms full-turn margin、overrun/deadline fault 不变。
- 预期收益：boot ~103.7s→~72.9s（−30.8s；extended 侧约 −31.5s）；单用 A 仍 ~160s。
- 反例/风险：新增 gap 采样可能触及 2ms coordination（trace 最大 gap 1.04ms，余量 ~0.96ms）；
  `wall_margin_ns > operation_margin_ns` 与 `!separate` 前提要逐路径核对；必须加
  captured-trace 重放与 native 无 `COORD_OVERRUN` 的验证（可复用
  `tests/host/test_f02_media_recovery_headroom.py` 的模式，但 fixture 换成 dynamic run）。

### P2（需 owner 决策）— FILE owner 预算 12ms→~30–36ms（和/或 peer 分配）

- 文件/行：`tools/native_dynamic_sdk_fixture.py:68`（`OWNER_BUDGET_NS=12_000_000`）；
  它进入 `file_owner.prepare` 的签名 grant（`:400`）和 `file_owner.rs:152` 的 `ThreadSpec.budget_ns`；
  观测检查在 `file_owner_budget.rs:281`。`file_owner.rs:66` 只校验范围，不绑定 12ms。
- 预期收益：dynamic 87.5s→~33s（30ms）或 ~29.6s（36ms）；单用 B 总 ~133–137s。
- 风险/反例：改变签名 fixture 输入、回执/哈希与 FILE 公平性（owner 从 12ms 提到 30ms，peer 分到 60ms）；
  需要确认这是 workload 预算决策而非“放宽断言”；必须重生成 fixture/source inputs 并重跑
  file-owner 相关 host/native 用例。**不应在没有 owner 明确同意时自行改。**

### P3（仅作结构性候选，不建议本轮做）

- 把 `READ_BYTES=256` 放大（`crates/posix/src/executable/paged.rs:26`、fixture `MAX_READ`/
  `dynamic_runtime.rs:338` 的 256 上限）或缓存校验页以减少二次读取：
  15013 次 fetch→按 4KB 约 1/4–1/16，动态阶段可降到 ~20s 级别；但会触碰 posix paged、
  对齐/staging 缓冲、metadata 校验与大量测试契约，不是最小修复。建议作为后续设计评估。

### 不推荐

- 只改 `--timeout 120`→更大或让 extended 算标准通过：extended 是 `diagnostic_only`、
  `qualifies_for_standard_ci=false`；这会把慢 runner 的预算问题藏起来。
- 只改 A 或只改 B 就宣称关闭 120s：模型上两者单独都不够（160s / ~137s）。

### 组合判断

| 方案（模型） | boot（s） | dynamic（s，含收尾） | 总（s） | 对 120s |
|---|---:|---:|---:|---|
| 现状（标准 120s 快照/扩展） | ~103.7 | ~87.5 | 191.2 | FAIL |
| A：boot media top-up | ~72.9 | ~87.5 | ~160.4 | 仍 FAIL |
| B：owner 30ms | ~103.7 | ~33.0 | ~136.7 | 仍 FAIL |
| A + B(24ms) | ~72.9 | ~40.1 | ~113.0 | 边缘可过 |
| A + B(30ms) | ~72.9 | ~33.0 | ~105.9 | 有余量 |
| A + B(36ms) | ~72.9 | ~29.6 | ~102.5 | 有余量 |

## 6. 验证计划（实现后必须执行）

1. **Host 确定性**（实现 worktree 内，不改断言）：
   - `python3 -B -m unittest tests.host.test_f02_dynamic_sdk_pacing -v`（本报告模型，已 6/6 OK）
   - `python3 -B -m unittest tests.host.test_f02_media_recovery_headroom -v`（非 dynamic 重放不受破坏）
   - `python3 -B -m unittest tests.host.test_signed_runtime_recovery -v`、
     `tests.host.test_signed_console_retry`（console/Recovery 分支）。
2. **Native（必须）**：在 PR head 上应用 A（和 owner 批准的 B）后重跑
   `native-dynamic-sdk` 标准 120s；判据：
   - 标准 `status=PASS`、`report.state=4`、dynamic `phase=4`、masks=7、`read_calls=7488`、
     `map_calls=486`、`stdout="cyxiaos-sdk:7\n"`、`qemu_exit=0`；
   - boot media batches 从 1092 降到 ~730–800（A 生效），或 `owner_peak_reserved_ns`
     从 12.0ms 变为新上限且 `read_contexts/窗` 上升到模型区间（B 生效）；
   - 无 `V020_SIGNED_RESIDENT_COORD_OVERRUN`/SECURE_DEGRADED，且 extended 不再需要。
3. 记录新 run 的 job/artifact/authorship；对比 `file-owner-windows`、`V020_SIGNED_MEDIA_BUDGET`、
   `V020_W11_MEDIA_IO_MAX_LATENCY_US`，区分代码收益与 runner 变化（同一 region/时段最好重复两次）。

## 7. 未验证边界 / 残余

- **没有在本机运行 QEMU 或 native gate**；没有改 kernel/crates/tools；无新 native run。
- **模型假设**：A 的 728.7 窗是用 trace 前 524 个 sampled 窗口的 actual 均值外推全 1092/1008
  batches；trace 在 ~54.2s 填满，54.2s 之后每窗 actual 未直接观测。B 的 reads/window 假设
  per-read owner/peer CPU 成本不变、调度器会按新预算等比例服务；peer 桥接 turn 数不缩放、
  scheduler 行为变化均未实测。
- **trace actual 的取法**：`failure-cpu0-budget-trace.bin` 未 seal（magic/version=0，
  `interpretation=RAW_CPU0_BUDGET_TRACE_MAY_BE_UNSEALED`）；本报告只把相邻行的 CPU 差
  当作该窗 grant 的 actual，并注明是解析重放，不是 verifier 结论。
- **环境混杂**：通过 run 在 us-west-2，失败 run 在 southcentralus/westus2；无法排除
  region/机型/时段差异（也无法在本地复现），只能从“同 aarch64 源码 + 同计数器数量 +
  延迟分布显著不同”支持环境因素。
- **owner/peer 语义**：`peer` 在 `file_owner_budget.rs:180` 定义为 CPU3 上非
  `FILE_SERVICE_ROLE` 的线程；未单独捕获其具体线程/角色轨迹。12ms 是否是刻意公平性策略，
  需要 owner/设计确认。
- **未验证**：`force_reserve` 在 `try_reserve_media_recovery` 注入 dynamic boot 后的
  Coordination/console 交互、是否触发 COORD_OVERRUN；B 改 fixture 后所有 file-owner host
  测试与签名输入回执是否同步。

## 8. 后续实施记录：owner 批准候选 B（2026-12-19）

- 用户明确授权按本报告建议实施候选 B。`tools/native_dynamic_sdk_fixture.py` 的
  `OWNER_BUDGET_NS` 从 `12_000_000` 调整为 `30_000_000`：仍在原生
  `file_owner::qualify` 的 `[MAX_SLICE_NS, CPU_BUDGET_NS - MAX_SLICE_NS]`
  （2 ms..88 ms）界内，同窗 peer 保留 60 ms；不改 read 大小/数量、deadline、
  断言或生产 file-owner 常量。该变更只改变签名 fixture grant 的冷宿主 pacing，
  需要重新签名生成的 fixture 并由新的 Native dynamic SDK 运行确认。
- `tests/host/test_native_dynamic_sdk_fixture.py` 新增常量与边界守卫。
  `test_native_dynamic_sdk_fixture`、`test_f02_dynamic_sdk_pacing`、
  `test_native_dynamic_sdk_ci` 共 31 tests OK（skipped=1）。
- 候选 A 已在集成树实现（dynamic-trial boot media 同窗口 Recovery 余额复用）。
  A+B 的约 105.9 s 是模型估计，不是 native PASS；必须由新提交的 GitHub Actions
  标准 120 s 运行实测，若仍超时保留失败并继续定位，不放宽 120 s 门。
