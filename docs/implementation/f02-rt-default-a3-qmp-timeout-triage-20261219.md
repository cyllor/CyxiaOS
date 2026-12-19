# F02 DF07：a3 budget-off `QMP response timeout` 定向分诊（guest 活性停顿 vs RT 证据排水饥饿）

日期：2026-12-19。工作树 `work/v0303-f02-df07-a3-probe`，基线 `a4f7d2b3`（`source` 身份见 §2）。
任务 `task-34`：只读分析 `/tmp/cyx_d3_rt_art` 及 b555/a4 artifacts，重建每 window progress、
RT trace queue 交付、QMP read 次数和 probe 值，判断 a3（attempt 3）budget-off 的 90s
`QMP response timeout` 是 guest 活性停顿还是 evidence/drain starvation。

**本轮只新增本分析文件，未改任何产品/verifier 文件；文中的解码与状态机推演可用 §8 的脚本原样复现。**

---

## 1. 结论摘要

1. **`QMP response timeout` 是 90s wall deadline 在最后一次 `ringbuf-read` 等待中到期，
   不是 QMP/QEMU 挂死**（置信 0.95）。
   - 本次共 1782 条 QMP 请求：1770 次 `ringbuf-read`（主循环 id 2..1770 共 1769 次 + 超时后收尾 `serial_read()` id 1781 一次）、8 次 `pmemsave`、1 次
     `qmp_capabilities`、1 次 `stop`、1 次 `query-status`、1 次 `quit`；**没有任何缺少回复的
     请求**，`qemu-stderr.log` 0 字节，`qemu_exit=0`。
   - 主循环每次 `serial_read()` 之后固定 `time.sleep(0.05)`（`tools/verify_v0303_realtime_default.py:930-951`）。
     在 id 1770 之前有 1768 次已完成的迭代，故其发送时刻 ≥ `T0 + 88.4s`。若这是“5s 内
     QMP 不回复”的 mid-run stall，则 `Te = send + 5 ≥ T0 + 93.4s`，与 `Te ≤ T0 + 90`
     （`qmp.deadline`）矛盾；所以 `Te` 只能等于 `T0 + 90`。反推 `T0 = STOP − 90s =
     04:49:22.299Z`，与 job 日志的验证步骤窗口（`04:46:07`–`04:50:52`）一致。
   - 平均迭代 `90s / 1769 = 50.88ms` = 50ms sleep + 约 0.88ms QMP 往返，自洽；read id 1750
     首次携带 window 889 的 progress 帧：`(1750−2)×50.88ms = 88.93s` ↔ `window 889 = 88.9s`，
     说明宿主机时钟与 guest `now_ns()/WINDOW_NS` 基本同速，时间线可对齐。
2. **“只交付 RT_ADMIT” 可以被 evidence/drain starvation 完整解释，且是确定性条件成立**
   （置信 0.9）。
   - 唯一调用 `queue_realtime_trace` 的位置是 `queue_activity` 的 `Roles`-else 分支
     （[signed_resident.rs:3922-3978](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-df07-a3-probe/kernel/src/arch/aarch64/production/signed_resident.rs#L3922-L3978>)）。
     `Budget`/`Business` 两个分支都会把 `*proof_window` 抬到 `window + EVIDENCE_WINDOWS`
     （`EVIDENCE_WINDOWS=4`，[signed_resident.rs:160](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-df07-a3-probe/kernel/src/arch/aarch64/production/signed_resident.rs#L160>)、
     [:3939-3965](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-df07-a3-probe/kernel/src/arch/aarch64/production/signed_resident.rs#L3939-L3965>)）。
   - a3 的 console 节奏实测为**每次 console turn 推进状态机约 4 个 window**：progress
     的 `a` 严格以 12 (=3 帧 × 4 window) 递增（372→384→…→889；44 帧共 43 个 Δ，其中 42 个 =12、1 个 =13，在 516→529）。
     此时序列恰为 `progress@W → CPU@W+4 → Business@W+8 → (Roles)@W+12`，
     而 `proof_window` 在 Business 后正好为 `W+12`，故 `Roles if window >= proof_window`
     永远命中 progress 分支，`Roles`-else 永不执行 → 除启动后第一次 `RT_ADMIT` 外，
     RT trace 全部留在 `TRACES` 里不排水。
   - 对照：b555 / d2 / d5（PASS）progress Δ=6–7；d4（RT trace 全部交付）Δ=8–9，三帧之外
     还夹着 `RT_SETTLE` 等帧，`Roles`-else 能反复进入。d1（Δ=12，但每 cycle 是 4 帧 =
     progress+CPU+Business+RT事件，即约 3 窗/帧）也能进入 `Roles`-else 并排到 5 个
     `RT_SETTLE`，直到 UART 帧交织被 corrupt。**“12 窗/cycle”是否饥饿，取决于它是 3 帧×4 窗
     还是 4 帧×3 窗**；a3 正是 3 帧×4 窗的 fixed point。
3. **guest 没有整体停机，但 business 的“已结算 turn”确实从 38.4s 起冻结**（观察，置信高）。
   - CPU0 一直工作到 deadline：`V020_SIGNED_STARTUP_WAIT_TRACE` 的 latest deadline =
     89.902s（`run.json:142-144`），`count=1475`；progress 帧一路发到 window 889（88.9s），
     `V020_SIGNED_RESIDENT_CPU` 的 charged 从 1.54s 增到 1.97s。
   - 但 `V020_SIGNED_BUSINESS_PROGRESS`（payload 就是 `signed_business::progress()` =
     `TURNS[0..3]`）从 window 384 起直到 877 的 **42 帧全部是 `a=3502 b=26 c=3500`**（889 的那一帧只到了 70/77 字节，正是 pending 的 seq 183）；
     window 372 的首帧是 `a=3370 b=26 c=3367`。即 `TURNS[0]`/`TURNS[2]` 在 38.4s 后冻结
     50.5s，`TURNS[1]`（RT）从首帧起就是 26。
   - probe 进度也只到 `1.166B / 8.14M / 1.157B`（d5 PASS 为 `3.52B / 12.99M / 3.53B`），与
     “turn 数 3502 vs 7015”一致。
4. **RT 任务本身更可能已按设计到达 terminal（`StopReserve`），而不是“RT 没跑/卡住”**（推断，
   置信约 0.6–0.7）。
   - `TURNS[1]=26` 与 b555（PASS）和 d4 的 terminal 计数 26 完全相同；d5/d2 为 27。
     四个 PASS/已交付用例都满足 `RT_STOP reason=7`，且 `consumed + tail = 30,000,000ns`。
   - 26 个成功 turn 对应应产生 26 条 `RT_SETTLE`；a3 的 `TURNS[1]=26` 说明这些 settle
     已发生。缺的只是把 `RT_LIMIT/RT_ANCHOR/RT_RELEASE/RT_SETTLE×26/(RT_TAIL)/RT_STOP`
     从 `TRACES` 排到 UART。
   - **但** 当前 artifact 没有保存 RT trace 环内容，无法直接看到 `RT_STOP` 是否已入队
     （见 §6 的 P1）；若 P1 显示 written=30 且无 kind=7，则说明 RT 是在第 26 个 turn 后
     停住而不是到达 StopReserve。
5. **判别**：a3 的直接失败原因是 **evidence drain starvation**（`candidate()` 依赖已交付
   的 `RT_STOP`，而排水通道在 4 窗节奏下结构性关闭，见
   [verify_v0303_realtime_default.py:911-918](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-df07-a3-probe/tools/verify_v0303_realtime_default.py#L911-L918>)）。
   “guest 活性停顿”是一个**同时存在但独立**的现象（general TURNS 冻结，且 d1 这种“不饥饿”的
   慢宿主 run 也出现冻结）；它**不能**用来说明“RT 没跑”。在修好排水前，即使 RT 已停止，
   a3 也永远不可能满足 `candidate()`。

---

## 2. 证据身份 / 范围

| 项 | 值 |
| --- | --- |
| 工作树 / 分支 / 基线 | `work-v0303-f02-df07-a3-probe` / 同名 / `a4f7d2b3` |
| artifact | `/tmp/cyx_d3_rt_art/_temp/rt-default-evidence/budget-off`（以及同根 `periodic-on`、`periodic-off`） |
| run / attempt | `50442654053` / 3（artifact `17292685495`，已过期，用本地解压副本） |
| artifact `source.json` head | `749769d76bfe1fe70753a3e429276be4d0bacec4`（PR merge head） |
| 源文件身份 | `source.json` 的 **3147/3147** 个文件 sha256 与当前 `a4f7d2b3` 工作树逐字节相同（脚本比对，0 差异）→ 本文源码行号对 artifact 有效 |
| kernel ELF | `7afd1a376caf08b56f21b0dd71417d8737e6d76bcaede752e373d096f879c75c`；**b555、d1–d5 六份 budget-off artifact 全同** |
| QEMU binary | a3 `8d168e11f3f5…`；**d2 同为 `8d168e11f3f5…`（d2 PASS、d3 FAIL）**；b555=`6a04096f71b3…`，d4/d5=`db4f16730c74…` |
| 失败 error | `QMP response timeout`（`run.json:65`） |
| transport | frames=182, lost=0, corrupt=0, pending_bytes=70（`run.json:226-229`）；`qemu_exit=0`（`run.json:223`），`qemu-stderr.log` 0 字节 |
| 序列化哈希 | serial `b039b467…`，qmp `985690dd…` |

> 结论：a3 的 budget-off 与 d2 的 budget-off **同 kernel、同 QEMU**，一 FAIL（QMP timeout）一 PASS；
> b555/d4/d5 的 budget-off kernel 也完全相同。这是时序敏感而非源码回归的又一直接证据。

---

## 3. 时间线重建（QMP read、window、trace、probe）

### 3.1 QMP：1770 次 read，最后超时在 deadline 上

- 文件：`/tmp/cyx_d3_rt_art/_temp/rt-default-evidence/budget-off/capture/qmp.jsonl`（3567 行）。
  - 1769 次主循环 `ringbuf-read`（id 2..1770）中 **161 次有数据、1608 次返回空串**；超时后收尾的 id 1781 为空串。
  - 有数据的 read 覆盖 182 个完整 UART 帧；最后一条完整帧是 seq 182（`V020_SIGNED_RESIDENT_CPU
    a=1972575384 ...`），由 read 1757…1763 拼出。
  - **seq 183（`V020_SIGNED_BUSINESS_PROGRESS`）只到了 70/77 字节**：read 1765 给 22B 头、1767
    给 24B、1769 给 24B，缺最后 7B（`00\n` + CRC32）。`pending_bytes=70` 即 decoder buffer 中
    这截帧；`serial.bin` = 14,443 B。
  - read 1770 发出后没有在剩余时限内拿到回复；超时 handler 才发 `stop`（id 1771）：
    [qmp.jsonl:3540-3544](</tmp/cyx_d3_rt_art/_temp/rt-default-evidence/budget-off/capture/qmp.jsonl#L3540-L3544>)。
    随后才收到 `{"return": "", "id": 1770}`（空串）、`STOP` 事件、stop 的 return。
    → 不是“请求丢失”，是“回复晚于 deadline”。
- `Qmp.receive` 在 `time.monotonic() >= deadline` 时抛 `QMP response timeout`
  （[tools/run_qemu.py:56-70](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-df07-a3-probe/tools/run_qemu.py#L56-L70>)）；
  `deadline = time.monotonic() + 90` 就在 Popen 之后（verify `:924`）。`execute` 的
  `receive` 截止 = `min(now+5, qmp.deadline)`（`:76,80`）。
- 反证“5s mid-run stall”：见 §1.1 的不等式。另一面，最后一次 `ringbuf-read` 的回复在
  `stop` 之后很快到达（stop→SHUTDOWN 仅 18ms，见 qmp STOP 时间戳 `1797655852.299234`、
  SHUTDOWN `…317123`），说明 QEMU 主循环仍在处理 QMP。

### 3.2 每 window progress 与 TURNS

`V020_SIGNED_RESIDENT_PROGRESS a=window b=mask0|c c=mask2|c`（`queue_progress`，
[signed_resident.rs:3980-4008](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-df07-a3-probe/kernel/src/arch/aarch64/production/signed_resident.rs#L3983-L4006>)），
`V020_SIGNED_BUSINESS_PROGRESS a/b/c` 就是 `signed_business::progress()` 返回的
`TURNS[0..3]`（[signed_business.rs:1538-1540](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-df07-a3-probe/kernel/src/arch/aarch64/production/signed_business.rs#L1538-L1540>)），
按 slot−1 计数（`TURNS[index]`，`index = slot − 1`，[signed_business.rs:2131](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-df07-a3-probe/kernel/src/arch/aarch64/production/signed_business.rs#L2131>)）。
RT contract 绑定 selector 2 → slot 2 → `TURNS[1]` = `b`（`contract_for(slot as u16, …)`，
[signed_business.rs:1091](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-df07-a3-probe/kernel/src/arch/aarch64/production/signed_business.rs#L1091>)；`write_fixture(...selector=2...)` verify `:542-544`）。

a3 全量序列（`serial.txt:101-364`）：

| window `a` | `RESIDENT_PROGRESS` | `BUSINESS_PROGRESS (a,b,c)` | 说明 |
| ---: | ---: | --- | --- |
| 372 | ✓ | 3370, 26, 3367 | 首帧；`RT_ADMIT` 在它前 8 个 read（`serial.txt:101`） |
| 384 | ✓ | 3502, 26, 3500 | 最后一次增长 |
| 396…889 | 每 12 递增（1 处 +13） | **始终 3502, 26, 3500**（42 帧） | 冻结 50.5s |
| 889 | ✓ | 3502, 26, 3500 | 最后一帧在 88.9s；下一帧应为 901（90.1s，超时之后） |

- 共 44 个 progress 帧，Δ 序列：`12×12, 13, 12×30`（42 个 12 + 1 个 13，合计 517）。
- `TURNS[1]` 从首帧起一直是 26。`V020_SIGNED_BUSINESS_PROGRESS` 的 `a/c` 在 384 之后不动。
- 交叉核对：d3 `probe` 的 `last_iteration`（每 turn 内层循环 `str x24,[x19,#40]`）为
  `1,166,205,414 / 8,141,765 / 1,157,140,484`；除以 `TURNS` 得 333k / 313k / 331k 次迭代每 turn；
  b555（PASS）为 499k / 469k / 499k，d5（PASS）为 502k / 481k / 503k。`completed` 三槽全 0
  （budget 的 `terms=2^32` 未完成）。说明 a3 只是“每个 turn 的迭代更少 / 速度慢”，不是
  “有没有跑”；`last_iteration` 与 `TURNS` 也一致（冻结后没有新 turn）。

### 3.3 console 节奏 → 状态机 fixed point（关键）

- 每 window 的 CPU0 预算 trace（`V020_SIGNED_CPU_BUDGET_TRACE.bin`，20×u64 头 + 8×u64/行，
  `CAPACITY=4096`，[signed_budget_trace.rs:10-30](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-df07-a3-probe/kernel/src/arch/aarch64/production/signed_budget_trace.rs#L10-L30>)）
  显示 window 384–489 每窗固定 2 个 grant：
  - Coordination slot 8（Supervisor，`id=11, gen=1`）quota=500,000（actual ≈ 240k）；
  - console turn（scope=4，slot0）quota 均值 **306,377**（284,030–315,598）；相邻行 tick 差估算的
    actual 均值 **222,310**（73% quota）——落在 `permitted()` 的 `quota/4` 余量刹车点附近
    （[console_turn.rs:82-104](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-df07-a3-probe/kernel/src/arch/aarch64/production/signed_resident/console_turn.rs#L82-L104>)）。
  - 106 个 console grant 覆盖 106 个 window：**每 window 恰好 1 个 console turn**。
  - 每 turn 只排约 **24 字节**：串口帧 70–90B 被按 21/23/24/12… 切 3–4 段（例如 `qmp.jsonl`
    1750–1755 是 seq 181 的 4 段；1765–1769 是 seq 183 的 3 段）。182 个完整帧共 14,443 B /
    90s ≈ 160 B/s。d5（PASS）在 21.7s 内交付 119 帧 ≈ 5.5 帧/s（同样受 1 turn/window 与
    `TX_BYTES_PER_TURN=64` 约束），说明快宿主上每帧 ~1–2 turn、排水速率足以让 `Roles`-else 反复执行。
  - 同期的 `100000`（Recovery，`settle_pending_business` 的 `SETTLEMENT_CPU_NS`）grant 只在
    window 340–381 出现 15 次，**381 之后一个都没有**；`8000000` full Recovery grant 在 338
    之后也没有。window 384 之后 CPU0 的 trace 只有 Supervisor + console 两种 grant，
    一直持续到 trace 在 49.0s 写满（4096 行，`record()` 满后静默 return，
    [signed_budget_trace.rs:230-233](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-df07-a3-probe/kernel/src/arch/aarch64/production/signed_budget_trace.rs#L230-L233>)）。
- 状态机（`queue_activity`，[signed_resident.rs:3922-3978](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-df07-a3-probe/kernel/src/arch/aarch64/production/signed_resident.rs#L3922-L3978>)）
  在每窗 1 个 console turn、每帧需 ~4 turn 时：
  - window W 做 `Roles if W >= proof` → `progress`，`proof=W+4`，`next=Budget`；
  - W+4 做 `Budget` → CPU，`proof=max(W+4, W+8)=W+8`，`next=Business`；
  - W+8 做 `Business` → business progress，`proof=max(W+8, W+12)=W+12`，`next=Roles`；
  - W+12 做 `Roles`：`W+12 >= proof` → 又命中 progress 分支（不执行 else 里的
    `queue_recovery_report` / `queue_realtime_trace`），`proof=W+16` …
  → 从 372 起产生 `Δa=12` 的稳定循环，**`Roles`-else 只在启动 roster 后、第一次 proof 到期前
  被执行过一次，交付了 `RT_ADMIT`（`serial.txt:101`）**。之后 `RT_LIMIT` 及以后全部留队。
- 对照实验（同一套状态机，仅看每 cycle 的帧数与 Δa）：

  | artifact | budget-off 结果 | Δa | 每 cycle 帧 | RT 事件交付 |
  | --- | --- | ---: | --- | --- |
  | b555 | PASS | 6 | progress/CPU/Business + ... | ADMIT,LIMIT,ANCHOR,RELEASE,26×SETTLE,TAIL,STOP |
  | d2 | PASS | 6–7 | 同上 | 27×SETTLE + TAIL + STOP |
  | d5 | PASS | 6–7 | 同上 | 27×SETTLE + TAIL + STOP |
  | d4 | FAIL（probe 假阳性；`check()` PASS） | 8–9 | progress/CPU/Business + 1–2 RT | 26×SETTLE + TAIL + STOP |
  | d1 | FAIL `corrupt UART trace` | 12 | **4 帧**：progress/CPU/Business + 1 RT | ADMIT + 5×SETTLE（之后 corrupt） |
  | **d3** | FAIL `QMP response timeout` | **12** | **3 帧**：progress/CPU/Business | **仅 ADMIT** |

  在窗口总数相同的前提下，**只有 d3 是“Δa=12 但每 cycle 3 帧（=4 窗/帧）”**，这正好踩中
  `EVIDENCE_WINDOWS=4` 的 fixed point；d1 的 Δa 也是 12，但它是 4 帧 × 3 窗，`Roles`-else
  仍会被走到。b555/d2/d5/d4 的 Δa 更小，排水充足。**这就解释了为什么“只有 RT_ADMIT”与
  “UART valid（lost=0/corrupt=0）”会同时成立**：不是丢了，是根本没发。

### 3.4 trace 饱和与 CPU0 存活性

- `V020_SIGNED_CPU_BUDGET_TRACE.bin`：header magic/version/count **全为 0**（从未 `seal`，
  `seal()` 需要 `complete_role_windows>=8` 或退休路径，[signed_budget_trace.rs:287-330](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-df07-a3-probe/kernel/src/arch/aarch64/production/signed_budget_trace.rs#L287-L330>)）；
  4096 行全部非零，**最后一行 row 4095 在 wall 49.000079s**，之后 trace 不再记录（满）。
  → 49.0s 之后的 guest 行为在 budget trace 中不可见（这也是“进度/探针线索不唯一”的一部分）。
- `V020_SIGNED_STARTUP_WAIT_TRACE.bin`（424B）：`count=1475`、`sequence=2950`、
  `maximum_ordinal=326`、`latest.deadline_ns=89,902,208,336`（`start_wall 89.901218s`,
  `end_wall 89.902367s`）、`maximum.deadline_ns=32.6s`（wall 91.5ms）——这是 `idle_until` 里
  `WaitProbe` 的写入（[signed_resident.rs:1409-1435](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-df07-a3-probe/kernel/src/arch/aarch64/production/signed_resident.rs#L1409-L1435>)），
  说明 **CPU0 的 resident 循环直到 89.90s 还在正常跑 wait/deadline**，不是整体停机。

### 3.5 probe 值

`probe-{1,2,3}.bin` 是 `BACKING` 里 3 个 business root 的 64B EL0 probe（`probe_locations()`，
verify `:624-651`；magic=`CYXRT001`，layout：magic, completed, total, wake, terms, last_iteration,
reserved0, reserved1，verify `:316-329`）：

| 槽 | 身份 | a3 last_iteration | a3 completed | 参考（d5 PASS） |
| ---: | --- | ---: | ---: | ---: |
| 1 | GENERAL | 1,166,205,414 | 0 | 3,524,664,801 / 0 |
| 2 | RT (selector 2) | 8,141,765 | 0 | 12,992,916 / 0 |
| 3 | GENERAL | 1,157,140,484 | 0 | 3,527,189,739 / 0 |

- RT 槽仍是 `completed=0`，符合 budget 契约的“不得完成”（TERMS=2^32）；`last_iteration=8.14M`。
- `V020_SIGNED_ROLE_PROBE_2/8.bin` 是另一套 role probe（本 case 全 0），与本次判别无关。
- 单点 probe 无法区分“停在原地”与“正在跑但没结算”；**需要时间序列**（§6 P2）。

---

## 4. 两个假设的检验

| 假设 | 预测 | 观察 | 判定 |
| --- | --- | --- | --- |
| H1 `RT 没运行 / RT 活性停顿`，所以只有 RT_ADMIT | `TURNS[1]` 应很小或早停；`RT` 相关 settle 数与 turn 数不匹配；RT 没有走到 StopReserve | `TURNS[1]=26`（=b555/d4 terminal 值）；26 个 RT turn 意味着本应产生 26 条 RT_SETTLE，却一条都没排出来（drain 被结构性关闭）；`TURNS[0]/[2]` 冻结说明“general 活动”确有停顿，但不是 RT 专属 | **部分成立（仅 general 冻结），不解释 only RT_ADMIT** |
| H2 evidence drain starvation：guest 已有 RT 事件，只是没排 | 只有 RT_ADMIT 被送达；之后序列是固定 3 帧循环；Δa = 3×EVIDENCE_WINDOWS；对照快节奏 artifact 都能排完 | 全部吻合：Δa=12=3×4；状态机在 4 窗/帧时 Roles-else 不可达；b555/d2/d4/d5 的 Δa=6–9 都排完；d1 4 帧×3 窗也排水 | **成立（高置信）** |
| H3 QMP/QEMU 挂死 | 有请求无回复；5s 超时；QEMU 不响应 stop/quit | 所有请求都有回复；无 5s stall（不等式）；stop→SHUTDOWN 18ms；qemu_exit=0、stderr 空 | **反驳** |
| H4 源码/内核回归 | 同 kernel 应同样结果；或代码 diff 可解释 | a3 与 d2 **同 kernel 同 QEMU**（8d168e11）一 FAIL 一 PASS；six budget-off artifacts kernel 全同 | **反驳** |
| H5 host 慢只导致 trace 排得慢（非结构性） | 慢节奏下 Roles-else 仍会被走到 | 4 窗/帧时 `proof_window` 数学上永远追上；不是“慢”，是“卡在阈值” | 支持“结构性 starvation”，慢宿主是触发条件 |

**触发条件 / 贡献因素**（区分）：
- **触发条件**：慢/抖动宿主（a3 的 63-test host 耗时 27.4s，快组约 20.5–21.3s；guest 可达
  anchor 25.5–34.1s vs 13.1–14.3s，来自既有诊断）使 console turn 每 turn 只能排 ~24B、
  每帧需 4 窗 → 正好落在 `EVIDENCE_WINDOWS=4` 的 fixed point。
- **贡献因素**：`queue_activity` 只在 `Roles`-else 单点排水；`proof_window = window+4` 恰
  等于慢节奏的帧周期；`EVIDENCE_WINDOWS=4` 与 `CONSOLE_TURN_NS=1ms`/`CONSOLE_GAP_HEADROOM_NS=1.5ms`
  固定值；`TX_BYTES_PER_TURN=64` 但实际每 turn 受 quota/4 余量限制只能发 ~24B。
- **未定**：general TURNS 38.4s 冻结的机制（候选：慢宿主下的 completion carry/quarantine 使
  worker 被 retire；见 §6 P2/P3）。它与 drain starvation 无因果证据。

---

## 5. 现有证据是否已有结论

- 本轮之前的总诊断把 a3 列为“未决 0.5”，只写到“90s deadline + 证据/drain 饥饿、guest 活性
  待区分”。本轮把它推进到：
  1. QMP timeout 的算术已可**证明**为 deadline（非 hang）；
  2. drain starvation 从“强时间相关假说”变成了**确定性 fixed point**（4 窗/帧 × EVIDENCE_WINDOWS=4），
     且横向被 6 个 budget-off artifact 的 Δa/帧数/交付数支持；
  3. “guest 活性停顿”被证实**存在于 general TURNS**（38.4s 起冻结），但**不解释** only
     RT_ADMIT，也不是 RT 专属。
- 仍然缺的**唯一判别性数据**：失败时 RT trace 环（`TRACES`）的 `written/read/lost` 和
  未交付记录内容（§6 P1）。当前 `capture_failure_observations` 只存 budget trace +
  startup wait（verify `:790-830`），不存 `TRACES`；`TRACES` 是静态符号，可在失败 stop 后
  直接 `pmemsave`，无需改内核。

---

## 6. 最小可证伪后续探针（按性价比排序）

### P1（决定“RT 是否已到 terminal”）——失败时 dump RT `TRACES` 环（最小，1 次 pmemsave）

- 符号（d3 kernel ELF）：`_ZN12cyxia_kernel3smp10production15signed_business8realtime6TRACES17he6a4db1a42aa6a12E`，
  PA 由 ELF 符号表取；**size = 16,544 B = 4 × 4,136**（`CAPACITY=4096` 在 start_catalog 下
  实际为 `RECORDS=128`；每个 `Trace<128>` = events 128×32=4096B + `written/read/lost/reported_loss` 各
  8B + `last_was_loss` + padding = 4136B；[observation.rs:26-40](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-df07-a3-probe/kernel/src/arch/aarch64/production/signed_business/realtime/observation.rs#L26-L40>)、
  [realtime.rs:26-33](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-df07-a3-probe/kernel/src/arch/aarch64/production/signed_business/realtime.rs#L26-L33>)）。
- 做法（verifier 侧最小改动，现有 5s `qmp.deadline` 内）：`pmemsave(pa, 16544, …)`，或只读
  slot2 偏移 `2×4136` 的 `written/read/lost/reported_loss` 与其间 `Event{kind,a,b,c}`。
- 判据（slot 2；Event.kind 映射见 `realtime.rs:40-53`）：
  - `written − read` 的待交付记录里出现 **kind=7（RT_STOP）**，`lost==0` →
    **guest 已到 terminal**，a3 是纯 evidence starvation；修 `queue_activity`/排水即可关闭。
  - `written==30`（4 个 ADMIT/LIMIT/ANCHOR/RELEASE + 26 个 SETTLE）、无 kind=7、`read==1`、
    `lost==0` → RT 在第 26 turn 后未产生 terminal → 需查 scheduler 为什么不再 dispatch
    （见 P2/P3）。
  - `lost>0` → 出现实际 trace 溢出，另议。
- 现有 `capture_failure_observations`（verify `:790-830`）只 dump budget/wait → 这是唯一需要补的。

### P2（区分“general 冻结”是 dispatch 停、worker retire 还是只是慢）——运行时 TURNS/probe 时间序列

- 在探索循环里每 ~1s（沿用原 90s deadline，不新增 guest 权限）用 `pmemsave` 采 24B
  `TURNS`（符号 `_ZN12cyxia_kernel3smp10production15signed_business5TURNS17h69b0b974ca7f437bE`，
  size 0x18）+ 现有 3 个 probe 页；或只在 `candidate()` 检查旁记录 `(t, TURNS, probe …)`。
- 判据：
  - TURNS 在某时刻后静止、probe `last_iteration` 也静止 → worker 不再 dispatch/已 retire；
  - TURNS 静止但 probe 仍增长 → worker 正在跑但未结算（settlement/回收停滞）；
  - 若 TURNS 在 384 后恢复增长 → 只是一次抖动，不是永久停顿。
- 与 d5/b555 的 TURNS 曲线对照（它们到结束一直增长）可判“这算不算异常”。

### P3（只在 P1 显示无 RT_STOP 时做）——记录 worker 的 dispatch 错误/retire 原因

- 在 `signed_business::worker()` 的 `let Some(Ok(Some(dispatch))) = dispatched else { … }` 分支
  与 `retire()` 入口加一个只读静态小表（slot、error 码、`now_ns()`、`TURNS`），失败时 dump。
- 候选机制（未证）：`Scheduler::dispatch_inner` 在 `quarantine_generation != 0` 时返回
  `Error::NotReady`（scheduler.rs:1144），而 worker 对任何非 `Busy` 的 `Err` 走 `retire()`
  （`signed_business.rs:2560-2580`）；`retire() -> !`。`carry_business_completion`
  （scheduler.rs:760-806 / 1709）在迟到 receipt 时把 actual 计到完成窗口，超 90ms 会
  `carry_failed` → `quarantine_generation = generation`（:1718-1726）。若 d3 的 general CPU
  因此被隔离，就同时解释 TURNS 冻结与只到 26 个 RT turn。**P3 可直接看 quarantine/error。**

### P4（无需 QEMU 的确定性回归）——状态机 cadence 重放

- 把 `queue_activity` 的 `proof_window` 状态机按 `[Roles, Budget, Business]` 与“每帧消耗
  `c` 个 console turn（=c 个 window）”建模（`w0` 为 roster 完成后的窗口，`proof=w0+4`，
  初始 `Roles`）：
  - `c=4` → **`Roles`-else 只在开头执行 1 次**（交付 `RT_ADMIT`），之后永远
    `progress→CPU→business→progress`，Δa=12、每 cycle 3 帧（=d3 型，已用 §8 脚本验证）；
  - `c=3` → 每 cycle 4 帧：`progress→CPU→business→Roles-else`，Δa=12 且能排水（=d1 型）；
  - `c=2` → `Roles`-else 每 cycle 多次，排水更充分（=快型）。
- 判据：断言 `c=4` 下 `Roles`-else 调用次数 ==1（仅 RT_ADMIT）；`c=3` 下 ==9/30（每 cycle 1 次）；
  `c=2` 下更多。可直接 pin a3 的机制，作为 DF04 修复前后的不变量测试。本轮未新增测试文件
  （DF04/DF08 正在同区域写测试，避免冲突）；报告 §8 已给出可运行的 12 行推演。

---

## 7. 未验证边界 / 残余

- 没有重跑 QEMU（只读分诊；且需要真实慢宿主才复现）。a3 的“4 窗/帧”来自 artifact 反推，
  不是本地重放。
- 未 dump `TRACES` 环 → “RT 是否已产生 RT_STOP”是推断（0.6–0.7），不是观察。
- `TURNS` 冻结 38.4s 的机制未知；`d1`（不饥饿）也出现冻结，提示它与 host 慢相关，但本轮
  不能给出 scheduler 内部状态证据。
- `V020_SIGNED_CPU_BUDGET_TRACE` 在 49.0s 满（4096 行）——49s 之后没有 CPU0 grant 记录；
  其“last row”不能当作 guest 停机的证据。
- `source.json` 与工作树 3147/3147 相同只证明文件字节；`749769d`(merge head) 与
  `a4f7d2b3` 的产品源相同；line number 以 `a4f7d2b3` 工作树为准。
- RT `RECORDS=128`：若 `TRACES` 中 `written` 超过 128 或 `lost>0`，说明在“只排 1 条且只一次”
  之前就已溢出——但 a3 目前 `RT_ADMIT` 之后一条都没排，优先怀疑排水而非溢出。

---

## 8. 复现（只读解码命令）

```bash
# 1) QMP 请求统计与最后超时段
python3 - <<'EOF'
import json
p='/tmp/cyx_d3_rt_art/_temp/rt-default-evidence/budget-off/capture/qmp.jsonl'
L=[json.loads(l) for l in open(p)]
from collections import Counter
print(Counter(x['message'].get('execute') for x in L if x['direction']=='send'))
print([x['message'] for x in L if x['direction']=='receive' and 'event' in x['message']])
EOF

# 2) trace 头/行/每窗 grant（20×u64 头，行 8×u64）
python3 - <<'EOF'
import struct
from collections import defaultdict, Counter
p='/tmp/cyx_d3_rt_art/_temp/rt-default-evidence/budget-off/capture/V020_SIGNED_CPU_BUDGET_TRACE.bin'
w=struct.unpack('<%dQ'%(len(open(p,'rb').read())//8), open(p,'rb').read())
print('hdr',w[:20]); rows=[w[20+i*8:20+(i+1)*8] for i in range(4096)]
by=defaultdict(list)
for r in rows: by[r[0]//100_000_000].append(r)
for wd in (372,383,384,400,489,490):
    print(wd,[(r[2], (r[4]&0xff)-1, (r[4]>>8)&0xff) for r in by[wd] if r[2]>0])
EOF

# 3) 串口 frame 序列 / progress / TURNS
python3 - <<'EOF'
import re,struct
p='/tmp/cyx_d3_rt_art/_temp/rt-default-evidence/budget-off/capture/'
s=open(p+'serial.txt').read()
print('progress',re.findall(r'RESIDENT_PROGRESS a=(\d+)',s))
print('bp',re.findall(r'BUSINESS_PROGRESS a=(\d+) b=(\d+) c=(\d+)',s)[:4], '...')
print('probes',[struct.unpack('<8Q',open(p+f'probe-{n}.bin','rb').read()) for n in (1,2,3)])
EOF

# 4) 状态机 cadence 推演（d3 的 4 窗/帧 fixed point）
python3 - <<'EOF'
def sim(c, steps=30, w0=100):
    w=w0; proof=w0+4; state='Roles'; drains=0; seq=[]
    for _ in range(steps):
        if state=='Roles' and w>=proof:
            seq.append((w,'progress')); proof=w+4; state='Budget'; w+=c
        elif state=='Budget':
            seq.append((w,'CPU')); proof=max(proof,w+4); state='Business'; w+=c
        elif state=='Business':
            seq.append((w,'business')); proof=max(proof,w+4); state='Roles'; w+=c
        else:
            seq.append((w,'Roles-else/RT')); drains+=1; w+=c
    return drains, seq
for c in (2,3,4):
    d,seq=sim(c); print('c=',c,'Roles-else calls:',d,'first:',seq[:8])
# 实测: c=4 -> 1 (仅 RT_ADMIT); c=3 -> 每 cycle 1 次 (d1); c=2 -> 更多
EOF
```

验证输出（本轮实跑）：`c=4 → Roles-else calls: 1`；`c=3 → 9`（30 步，每 4 帧 cycle 1 次）；
`c=2 → 9`（每 2 帧 cycle）。`c=4` 的前 15 步为
`[100 Roles-else, 104 progress, 108 CPU, 112 business, 116 progress, …]` —— 与 a3 从 372 起的
`Δa=12、每 cycle 3 帧、Roles-else 只 1 次`完全一致。

（阈值/常量位置：`EVIDENCE_WINDOWS=4` signed_resident.rs:160；`CONSOLE_TURN_NS=1_000_000`
:167；`CONSOLE_GAP_HEADROOM_NS=KERNEL_COORDINATION_LIMIT_NS*3/4` :177；`MIN_CONSOLE_TURN_NS=125_000`
:179；`console_turn_quota` :3370-3392；`proof_window` 初值 :3409；console turn 调用点
:3673-3760；`queue_activity` :3922-3978；`TX_BYTES_PER_TURN=64` resident.rs:37。）

---

## 9. 交付与残余

- 本文件为唯一新增；未改产品、verifier 或其它 lane 文件。
- 供下游 lane 的最小可执行项：**P1（dump `TRACES`）** —— 若 P1 证明 RT_STOP 已入队，则
  DF04 的排水修复方向（让 `Roles`-else 在慢节奏下仍能触及 / `proof_window` 不随帧推进而被推后）
  就是关闭 a3 类型的直接修复；若 P1 证明无 RT_STOP，则需要把“general/RT turn 冻结”转
  scheduler 侧（P2/P3）独立诊断，不能归咎于排水。
