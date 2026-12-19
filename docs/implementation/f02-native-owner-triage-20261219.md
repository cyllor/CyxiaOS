# F02 L17 Native owner 失败工件独立分诊（run 50432094071 / head fcbf724f）

> 结论：PR387 `work/v0303-f02-gapfix-20261219` 的 Native owner executors
> [run 50432094071](https://github.com/cyllor/CyxiaOS/actions/runs/50432094071)
> 共有 6 个 executor 失败 + 1 个 `host-contracts` 失败。**5 个 executor 的终止事实是
> CPU0 `V020_SIGNED_RESIDENT_COORD_OVERRUN` → `SECURE_DEGRADED`**（`jit`、`jit-tombstone`、
> `provider`、`runtime-fork-vm`、`runtime-epoll`），其中 3 个窗口可从原始 budget trace
> 逐事件重放到 2,000,000 ns 上限；**`runtime-parallel` 是已推进到 workload 后、没有
> COORD_OVERRUN / terminal_failure 的保守关闭 `exit_code=125`**，需按独立缺陷
> 另行定位（本报告只固定了它的观测边界，未唯一确定触发点）。
> `host-contracts` 是 `fcbf` 上的过时宿主测试（`native_d02_layout` 仍找旧 `GROUPS`
> 常量），已由后续提交 `0ae29256` 修复；在 `e44c89f2` 上单测已实际重跑 **OK**。
> **没有发现媒体 Recovery 故障或超时**：6 个 case 都到达 `BUSINESS_READY` 且
> `terminal_failure.phase=before_linux_retirement`；媒体/恢复预算没有超限标记。
> 本批失败属于 L06 所指的 **残余 COORD_OVERRUN** 一族（run 使用的 `fcbf` 不含
> `f59bb5a9` adaptive high-water / 2⁄3 pacing / pending-retry backoff 修复），但
> **adaptive high-water 单独对这些新窗口不起作用**（窗口前高水位均 < 1.5 ms 固定
> 预留，见 §6）；且 `runtime-epoll` 还并发出现一个 **2 ms dispatch 预算超支**
> （`actual=2,123,172 > reserved=2,000,000`，`Error::Budget`），是独立于 CPU0
> coordination 的另一条预算线。

## 1. 症状 / 影响 / 范围

### 1.1 Run 身份

| 项 | 值 |
| --- | --- |
| 仓库 / PR | `cyllor/CyxiaOS`，PR #387，分支 `work/v0303-f02-gapfix-20261219` |
| 被跑 head | `fcbf724fe087e253ffad3cf1731f0230f2572632` |
| run | `50432094071`，workflow `Native owner executors`，conclusion `failure`，02:31:13Z–02:37:05Z |
| base | `a58d48a1d9a3de0e92074f1e567804df4a60a16d`（PR base，与 L13 报告一致） |
| 分析工作树 | `/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219`，分支 `work/v0303-f02-native-triage-20261219`，HEAD `e44c89f2` |
| 构建身份 | 每份 `trial/summary.json` 的 `source_commit=fcbf724f…`，`run_sha256` 等于对应 `trial/guest/run.json` 的 SHA-256（见 §9） |
| 失败 job | `host-contracts` `155607931793`；`runtime-fork-vm` `155608026761`；`jit` `155608026779`；`runtime-parallel` `155608026829`；`jit-tombstone` `155608026836`；`runtime-epoll` `155608026842`；`provider` `155608026895` |
| 成功对照 | `runtime-arena`、`runtime-thread`、`runtime-continuation`、`runtime-fork`、`provider-dynamic` 均 success（本报告只重点读取 `provider-dynamic` 的 PASS 证据） |

**基线差异**：本工作树 HEAD `e44c89f2` 相对 run 的 `fcbf` 在 native owner 内核路径上无差异
（`git diff fcbf..HEAD` 仅 `workflow/realtime`、`file_owner/client_read.rs`、
`file_owner/execution_bridge.rs` 和 host tests/tools）。`fcbf` **不包含**
`f59bb5a9`（L06 adaptive pacing，现位于 `work/v0303-f02-gapfix-20261219` tip 的
`e44c89f2` 之上），也不包含 `0ae29256`（host harness 修复，已在本工作树）。因此本
报告固定的是 **run 50432094071 的构建**；不是对 gapfix 最新 tip 的判定。

### 1.2 观察到的失败形态

- **COORD_OVERRUN 类**（5 例）：serial 末尾是
  `V020_SIGNED_RESIDENT_COORD_OVERRUN a=… b=… c=…` 后接
  `V020_STARTUP state=SECURE_DEGRADED reason=signed_roles_fenced command=status`；
  `trial/guest/run.json` 的 `terminal_failure={marker:"SECURE_DEGRADED",
  phase:"before_linux_retirement", validated_uart_frame:true}`。
- **独立缺陷类**（1 例，`runtime-parallel`）：serial 无 COORD_OVERRUN、无 SECURE_DEGRADED；
  `terminal_failure=null`，`error="native EL0 assertion or conservative close: 125"`，
  `last_report={state:4, exit_code:125, syscalls:4, faults:2, ...}`。
- **host-contracts**：`native-methods.log` 中
  `ERROR: test_actual_frozen_startup_storage_contracts ... ValueError: expected one
  const declaration for GROUPS, got 0`；`Ran 444 tests in 178.109s; FAILED
  (errors=1, skipped=1)`。

### 1.3 预期行为

`tools/native_owner_native_ci.py` 的 `verify_report` 要求
`row["exit_code"] == 0`（[native_owner_native_ci.py:835](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/tools/native_owner_native_ci.py#L835>)），
并且 `summary.status == "PASS"`、`qemu_exit == 0`、workload contract 全部成立。5 个
COORD_OVERRUN case 在达到 business 阶段后被 Coordination fence 拒绝；`runtime-parallel`
的 workload `syscalls/request/faults` 已与契约相符但 exit_code 非 0。

## 2. 复现与证据采集

### 2.1 Artifact 获取

GitHub artifact zip 直连下载很慢（实测 11.5 MB `host.zip` 用了 4 分 35 秒）。本报告用
`/Volumes/MacData/CyxiaOS/v0.30.3/tmp/l17-native-triage-20261219/remote_zip_extract.py`
（**临时分析脚本，未提交**）对 artifact zip 做 **HTTP Range 选择性解压**：只取
`trial/guest/*`（不含 `*.raw.gz`、`qmp*.jsonl`）、`trial/summary.json`、`tools/driver.log`
等；完整 zip 的 SHA-256 取自 GitHub artifact API `digest`，并核对过 `host.zip` 的本地
SHA-256 与 API `digest` 相同（`47a84147…`）。下载/解压目录：

```
/Volumes/MacData/CyxiaOS/v0.30.3/tmp/l17-native-triage-20261219/artifacts/
  <case>-art/trial/guest/{run.json,serial.txt,failure-*.bin,native-*.bin,report*.bin}
```

每个 case 的 `serial.txt`、`run.json`、`failure-cpu0-budget-trace.bin` 的 SHA-256 见 §9；
`trial/summary.json` 的 `run_sha256` 与 `run.json` 一致（例：jit `ee3dc1ab…`）。

### 2.2 Budget trace 解码（本报告新增的可复核算术）

`V020_SIGNED_CPU_BUDGET_TRACE` 的布局（`signed_budget_trace.rs`）：`cyxia_startup_catalog`
下 `CAPACITY=4096`、`HEADER_WORDS=22`、`ROW_WORDS=8`（[signed_budget_trace.rs:10](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/kernel/src/arch/aarch64/production/signed_budget_trace.rs#L10>), [`:24`](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/kernel/src/arch/aarch64/production/signed_budget_trace.rs#L24>), [`:29`](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/kernel/src/arch/aarch64/production/signed_budget_trace.rs#L29>)）；
`rows.get(self.next)` 在 4096 行满后静默丢弃后续行（[`:230`](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/kernel/src/arch/aarch64/production/signed_budget_trace.rs#L230>)）。
本批 trace 都是未封口（header `magic=0, version=0, count=0`），仅作失败诊断。

解码/重放规则（与 [role_budget_v0199.rs:296](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/crates/kernel-core/src/control_plane/role_budget_v0199.rs#L296>) 的 `account_coordination_gap` 一致）：

- 行字段 `<8Q>`：`end_wall, end_cpu_tick, quota, deadline, scope, before, id, generation`；
  行区从偏移 `22*8=176` 开始。
- `scope==0` 是 continuous EL1 gap：`actual = end_cpu_tick − 上一行 end_cpu_tick`；
  以 `end_wall // 100_000_000` 记入结束窗口（跨窗 gap 的全部 debit 记到结束窗口，
  旧窗口只做 early upper-bound 检查）。
- `scope & 0xff == 4` 且 `slot=((scope>>8)&0xff)==0` 是 EL1 Coordination grant（console）；
  其 `actual` 等于该行与上一行 `end_cpu_tick` 之差。此算法与 **有 console 观测的**
  `runtime-epoll` 逐字节一致：console 观测 `actual=328,187`，trace row 4083 的
  tick delta 也是 `328,187`。
- `scope & 0xff == 5` 是 Recovery class grant（`quota=100,000` 或更大），**不计入**
  `kernel_coordination_spent`；`(scope&0xff)==4` 但 `slot!=0` 是 role coordination grant，
  同样不计入。窗口内 `kernel_coordination_spent` = 所有 gap actual + EL1 coordination
  grant actual（上限 `KERNEL_COORDINATION_LIMIT_NS=2_000_000`，
  [role_budget_v0199.rs:17](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/crates/kernel-core/src/control_plane/role_budget_v0199.rs#L17>)）。

**交叉校验**（三例可完整重放）：`console grant quota == 2,000,000 − 1,500,000 −
window_spent_before` 全部精确成立（`fcbf` 的 `console_turn_quota` 是固定 1.5 ms 预留，
[`signed_resident.rs:177`](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/kernel/src/arch/aarch64/production/signed_resident.rs#L177>)、
[`:3321-3336`](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/kernel/src/arch/aarch64/production/signed_resident.rs#L3321-L3336>)）；
重放出的“首次越限 gap”行号、`end_wall`、gap actual 与 serial 的 `b`/`a` 完全一致。
重放是未封口诊断解释，不是 verifier 的 PASS 证据。

### 2.3 本机可复现的单条 host 命令（已执行）

```bash
cd /Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219
git cyx-run python3 -B -m unittest -v \
  tests.host.test_process_vm_owner.ProcessVmOwnerTests.test_actual_frozen_startup_storage_contracts
# -> test ... ok; Ran 1 test in 11.156s; OK; exit 0
```

未在本机重跑 QEMU/QEMU-guest（run 在 Linux runner 上构建 QEMU 10.2.2 + 交叉编译 kernel，
本机没有等价的已构建 guest 输入）；本轮结论只基于 run 的原始工件与源码锚点。

## 3. 结果总表

| case | run 工件（artifact id / 大小） | 终止证据 | 分类 | 超限窗口 | 末段 gap `a`（serial） | 窗口 Coordination 总账 / 超限 | 置信度 |
| --- | --- | --- | --- | ---: | ---: | --- | --- |
| `jit` | 17286413680 / 42,948,170 B | serial L93 `COORD_OVERRUN a=67849 b=25975765008 c=0` → L95 `SECURE_DEGRADED`；`terminal_failure` validated | **COORD_OVERRUN** | **259** | **67,849** | **2,014,755**（gap 1,696,695 + console actual 318,060）；超 **14,755** | 高（e 确）；窗口总账高 |
| `jit-tombstone` | 17287245076 / 44,882,429 B | serial L93 `a=88348 b=39174697696 c=0` → L95 `SECURE_DEGRADED`；`terminal_failure` validated | **COORD_OVERRUN** | **391** | **88,348** | **2,004,758**（gap 1,688,024 + console 316,734）；超 **4,758** | 高（e 确）；窗口总账高 |
| `provider` | 17286526940 / 43,811,889 B | serial L93 `a=60500 b=39766145344 c=0` → L95 `SECURE_DEGRADED`；`terminal_failure` validated | **COORD_OVERRUN** | **397** | **60,500** | **2,035,989**（gap 1,722,408 + console 313,581）；超 **35,989** | 高（e 确）；窗口总账高 |
| `runtime-epoll` | 17287176193 / 45,029,574 B | serial L93 `a=75980 b=42000120560 c=1` → L95 `SECURE_DEGRADED`；另有 `ipc_first_stop`（window 419）`over_budget=true` | **COORD_OVERRUN（跨窗早检）+ 并行 2 ms dispatch 预算超支** | **419→420 跨窗**（c=1；早检窗 **419**） | **75,980** | 早检窗 419 已用 >1,924,020（trace 在 41.9138 s 饱和，精确总值未知）；并发 dispatch `reserved 2,000,000 / actual 2,123,172`（超 **123,172**，`Error::Budget`） | 分类高；总账中（trace 截断） |
| `runtime-fork-vm` | 17286239305 / 44,929,604 B | serial L93 `a=11852 b=42757478432 c=0` → L95 `SECURE_DEGRADED`；`terminal_failure` validated | **COORD_OVERRUN** | **427** | **11,852** | 总账 ∈ (2,000,000, **2,011,852**]（console actual 187,221；trace 在 41.3027 s / window 413 饱和，gap 总账未知） | 分类高；总账中（trace 截断） |
| `runtime-parallel` | 17286835935 / 44,917,250 B | 无 COORD / 无 SECURE_DEGRADED；`terminal_failure=null`；`error=…conservative close: 125`；`last_report.state=4, exit_code=125` | **已推进到 workload 后的独立缺陷（保守关闭 125）** | —（不是 COORD_OVERRUN） | — | 无 CPU0 协调超限；progress 与契约相符（见 §4.6） | 非协调预算=高；具体触发点=低 |
| `host-contracts` | 17287320405 / 11,579,896 B | `native-methods.log`: `ValueError: expected one const declaration for GROUPS, got 0`；444 tests, errors=1 | **过时宿主测试（已修复）** | — | — | 非产品缺陷；`0ae29256` 已修，`e44c89f2` 单测 **OK**（11.156 s） | 高 |

`provider-dynamic`（17286930861）在 run 50432094071 中 **PASS**（`summary.status=PASS`,
`guest status=PASS`, `terminal_failure=None`），不是失败 case；旧 head 141aa336 的
run 50431434629 中它同样 success（见 §4.8）。

## 4. 逐用例证据

> 每个 case 的路径简称：`A=<artifacts>/<case>-art/`。完整哈希见 §9。

### 4.1 `jit`（COORD_OVERRUN，window 259）

- serial（[`jit-art/trial/guest/serial.txt`](/Volumes/MacData/CyxiaOS/v0.30.3/tmp/l17-native-triage-20261219/artifacts/jit-art/trial/guest/serial.txt) L87）：
  `V020_SIGNED_BUSINESS_READY a=1 b=14 c=0`；L93 故障行；L95 fence 行。
- `run.json`：`terminal_failure={marker:"SECURE_DEGRADED",phase:"before_linux_retirement",validated_uart_frame:true}`；
  `failure_budget_trace.sha256=0ba85b70…`；`run_sha256=ee3dc1ab…`。
- trace：2,579 行（未达 4096 容量，完整覆盖 window 259）。末尾 `end_wall=25,975,765,008`
  = serial `b`。window 259：62 个 gap 合计 **1,696,695**；row 2501 EL1 console grant
  `quota=384,989`、`actual=318,060`；`2,000,000−1,500,000−384,989=115,011` 等于
  grant 前 gap 和（校验成立）。故障行（row 2578）：`spent_before=1,946,906`，
  gap `67,849` → **2,014,755 > 2,000,000**，超 **14,755**；`b` 与 serial 一致。
- 判定：固定 `CONSOLE_GAP_HEADROOM_NS=1.5 ms` 下，本窗 gap 需求 1,696,695 已超过
  1.5 ms 预留 196,695 ns，再叠加 console actual 318,060 → 越限。`jit_last_error`
  （`request_id=4`, wire_command 7 RegisterObject, stage 20, errno −13 Again,
  deadline 25,968,013,226, elapsed 1,561,088 ns）是**可重试的 VM 请求 deadline**，
  不是终止原因（见 §5.2）。

### 4.2 `jit-tombstone`（COORD_OVERRUN，window 391）

- serial L93：`a=88348 b=39174697696 c=0`；L95 SECURE_DEGRADED。
- trace：3,893 行，完整覆盖 window 391，末行 wall 与 serial `b` 相同。
- window 391：54 个 gap 合计 **1,688,024**；row 3825 console grant `quota=387,712`、
  `actual=316,734`；`2,000,000−1,500,000−387,712=112,288` 等于 grant 前 gap 和。
  末段 gap `88,348`：`1,916,410 + 88,348 = 2,004,758`，超 **4,758**。
- 分类：COORD_OVERRUN；gap 需求超 1.5 ms 预留 188,024。

### 4.3 `provider`（COORD_OVERRUN，window 397）

- serial L93：`a=60500 b=39766145344 c=0`；L95 SECURE_DEGRADED。
- trace：3,953 行，完整覆盖 window 397。
- window 397：60 个 gap 合计 **1,722,408**；row 3877 console grant `quota=381,490`、
  `actual=313,581`；`2,000,000−1,500,000−381,490=118,510` 等于 grant 前 gap 和。
  末段 gap `60,500`：`1,975,489 + 60,500 = 2,035,989`，超 **35,989**。
- 分类：COORD_OVERRUN；gap 需求超 1.5 ms 预留 222,408。
- `native_observations.runtime_admission_last_error` 记的是 stage 1
  `scheduler_lock_unavailable`（request 1, actor 258, at 39,710,559,536 ns）与 child
  terminal code 0（`runtime_wait`，39,733,081,424 ns）——均早于 39.766 s 的 fence，
  是“锁争用→保留后重试”的观察，**不是末因**。

### 4.4 `runtime-epoll`（COORD_OVERRUN 跨窗 + 并行 2 ms dispatch 超支）

- serial L93：`V020_SIGNED_RESIDENT_COORD_OVERRUN a=75980 b=42000120560 c=1`；L95
  SECURE_DEGRADED。`b=42,000,120,560` 落在 window **420** 的开头，`c=1` ⇒ 该 gap
  从 window 419 跨到 420。
- window 420 的 late check 只会有 `0 + 75,980 ≪ 2,000,000`，**不可能**在那里越限；
  因此越限来自 **window 419 的 early upper-bound check**：
  `spent_before_crossing + 75,980 > 2,000,000` ⇒ 跨窗前 419 已用 **> 1,924,020**。
  trace 在 4096 行（`end_wall=41,913,783,824`，window 419）已饱和；该前缀内
  window 419 = gap **572,150** + console **328,187** = **900,337**。由此
  41.9138–42.0 s 之间还有 **≥1,023,683 ns** 未记录的 419 窗 gap；**精确窗口总值不可从
  trace 得到**。
- 前缀内 console：row 4083 `quota=394,622`、`actual=328,187`；
  `2,000,000−1,500,000−394,622=105,378` 等于 grant 前 gap 和（与 console-turn
  observation 的 `actual=328,187` 一致）。
- **独立的 2 ms dispatch 预算超支（比 COORD_OVERRUN 早约 4 ms）**：
  `run.json.native_observations.ipc_first_stop`：
  `window=419, cpu=2, actor_id=258, epoch=1, sequence=400,
  reserved_ns=2,000,000, started_ns=41,980,254,624, deadline_ns=41,981,756,232,
  finished_ns=41,996,259,936, actual_ns=2,123,172, state=0, entered=1, continued=0,
  domain_error=5, reason="FAILED_SETTLEMENT", over_budget=true`。
  `domain_error=5` 是 `cyxia_prototype::domains::Error::Budget`（[types.rs:5-28](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/crates/prototype/src/domains/types.rs#L5-L28>)），
  即 `actual_ns > d.reserved_ns`（[scheduler.rs:1703](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/crates/prototype/src/domains/tasks/scheduler.rs#L1703>)、[`:1731`](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/crates/prototype/src/domains/tasks/scheduler.rs#L1731>)）。
  `run.json.diagnostic={reserved_ns:2000000, actual_ns:2123172, finished_ns:41996259936,
  settled:2, continued:0}`，`last_report={state:2, syscalls:1, faults:1,
  pending_resumes:3, exit_code:125, request_id:1}`。
- 分类：**COORD_OVERRUN 是终止 UART 事实（window 419 早检，跨界 gap a=75,980）**；
  同时存在一条 **2 ms dispatch 预算超支**，它走 `settlement.rs:288-308` 的
  `Origin::Parallel && result.is_err()` → `ipc::settlement_failed` →
  `request_retirement`（group-arena 分支）→ `retain_arena_exit_error(125)`。
  两条预算线都要修：只改 CPU0 gap/console 不会消除 2 ms dispatch 超支。

### 4.5 `runtime-fork-vm`（COORD_OVERRUN，window 427；trace 饱和）

- serial L93：`a=11852 b=42757478432 c=0`；L95 SECURE_DEGRADED。
- trace 在 4096 行、`end_wall=41,302,662,240`（window 413）饱和，**window 427 的 gap
  行全部缺失**（本 run 的 trace 止于故障前约 1.45 s）。
- 有 `failure-console-turn-observation.bin`：`start_wall=42,702,925,152`、
  `end_wall=42,704,716,480`（同属 window 427）、`grant=214,290`、`actual=187,221`、
  `overrun=0`。由固定 1.5 ms 预留的 quota 恒等式：grant 前
  `spent=2,000,000−1,500,000−214,290=285,710`；console 后 `472,931`。
  末段 gap `11,852` 使总账首次越 2,000,000 ⇒ **总账 ∈ (2,000,000, 2,011,852]**，
  且故障前已用 ≤2,000,000。gap 总账不可知（trace 4096 行上限。
- 参考：旧 head `141aa336` 的 fork-vm 是 window 417 / `a=113,543`（L06 commit 说明），
  **同一 case 不同 run 的窗口与末段值不同**，`a` 不是常量，不能拿旧窗口数字替代。
- 分类：COORD_OVERRUN；**window 427**。trace 饱和使“gap 需求 vs 1.5 ms 预留”的完整
  分解未知（可见前缀最大 gap 窗仅 846,341，window 5，不能外推 414–426）。

### 4.6 `runtime-parallel`（已推进到 workload 后，保守关闭 `exit_code=125`）

- `serial.txt`：**没有** `COORD_OVERRUN` / `SECURE_DEGRADED` / `DEADLINE` / `PANIC`；
  结尾停在 window 247 的 progress 行（`V020_SIGNED_RESIDENT_PROGRESS a=247
  b=32896 c=32768`, `V020_SIGNED_RESIDENT_CPU a=1049754611 …`），随后 guest 进程
  返回 rc=1。
- `run.json`：`error="native EL0 assertion or conservative close: 125"`，
  `terminal_failure=null`，`last_report={state:4, task_id:258, generation:1,
  syscalls:4, faults:2, pending_resumes:8, exit_code:125, vm_live_pages:0,
  reservations:0, request_id:4}`。对照 contract：`linux_process_syscalls=4`、
  `protected_request_id=4`、`necessary_mapping_faults=1` ⇒ **syscalls/request/faults
  皆与契约一致，仅 exit_code=125 不通过**（`verify_report` 在
  [native_owner_native_ci.py:835](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/tools/native_owner_native_ci.py#L835>)）。
- `parallel_progress={entered_cpu_mask:12, returned_cpu_mask:12, max_contexts:2,
  overlaps:2, metadata_contentions:7, outstanding_after_retirement:0}` ⇒
  两路 CPU2/CPU3 都进入并返回，无 outstanding；`child_failure.recorded=false`；
  `runtime_wait` 记 child terminal `actor 288 gen 1 code 0 at 18,800,116,016 ns`。
- `last_parent_dispatch`（从 `diagnostic` 摘）：`reserved_ns=2,000,000,
  actual_ns=78,026, finished_ns=19,002,549,216, settled=1, continued=1` ⇒
  **最后一条被观测父 turn 结算成功**，`diagnostic` 的 `vm_result=93` 是 exit
  syscall 93。`jit_last_error`（request 7, BeginWrite, metadata_gate, errno −13
  Again；`started=17,481,488,160 > deadline=17,480,661,595`）与
  `runtime_admission_last_error`（stage 1, scheduler_lock_unavailable, custody_mask 8）
  都是早先的 retry 观察，不能当末因。
- trace 4096 行止于 `end_wall=23,801,971,696`（window 238），**serial 已到 window
  247** ⇒ 故障前的最后若干窗口未记录；且本 trial 无 `ipc_first_stop`（`v0303-native-ipc-trial`
  不启用），无任何被保留的 settlement error code。`exit_code=125` 对应
  `linux_process.close()` 的 `get_or_insert(125)`（[linux_process.rs:313](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/kernel/src/arch/aarch64/production/signed_business/task_services/linux_process.rs#L313>)）
  或 `legacy_retirement::request_retirement` 的 `retain_arena_exit_error(125)`
  （[legacy_retirement.rs:42-45](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/kernel/src/arch/aarch64/production/signed_business/task_services/parallel/legacy_retirement.rs#L42-L45>)）；
  后者只由 `settlement.rs:288-308` 的 `request_failed_dispatch` 在
  `Origin::Parallel && result.is_err()` 时到达。**“某条并行 dispatch 结算失败”是
  目前最可能但未被工件直接记录的假设**：`child_failure.recorded=false` 且
  `last_parent_dispatch.settled=1` 都不能确认它；也不能排除 `close()` 的
  auth/unknown-dispatch 路径。
- 旧/新对照：**kernel ELF 逐字节相同**（同 `kernel.sha256=58f0e387…`，也同
  `source_commit` 的 kernel 输入）但旧 head `141aa336` 的 run 50431434629
  （artifact 17286915194）是 `COORD_OVERRUN a=114688 b=49648244896 c=0`（window 496，
  `last_report.state=1, syscalls=0, entered mask=4`），而本 run 已 `state=4,
  syscalls=4, entered/returned mask=12, overlaps=2`。⇒ **同一二进制出现不同结果，
  不是新的确定性代码回归；本次已明显推进到 workload 后阶段**。
- 分类：**workload 后的独立缺陷（非 COORD_OVERRUN）；根因未定，CLI 只看到 125 的
  保守终态**。置信度：非协调预算=高，具体触发点=低。

### 4.7 `host-contracts`（过时宿主测试，已修）

- 失败 step `Execute actual native methods and strong provider rejection controls`：
  `ERROR: test_actual_frozen_startup_storage_contracts
  (tests.host.test_process_vm_owner.ProcessVmOwnerTests...)`；
  traceback 在 `native_d02_layout()` →
  `ValueError: expected one const declaration for GROUPS, got 0`；`Ran 444 tests in
  178.109s; FAILED (errors=1, skipped=1)`。证据：`host-art/native-methods.log`
  L2118–L2140（`host.zip` SHA-256=`47a84147…`=API digest）。
- 原因（`fcbf` 源码）：`tests/host/test_process_vm_owner.py:215` 仍把
  `"GROUPS"` 列进 `declaration(source, ...)`，但 L02 D02 profile 化之后
  `d02_owner_v0199.rs` 只有 `MAX_GROUPS`（当前
  [`test_process_vm_owner.py:199-222`](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/tests/host/test_process_vm_owner.py#L199-L222>) 已改为
  `MAX_GROUPS`/`MAX_GROUP_THREADS`/`d02_profile.rs` 的 `D02Limits`/`D02Profile`）。
- 修复提交 `0ae29256 test(host): stage D02 profile layout in process VM owner harness`
  （`fcbf` 之后；本工作树已含）。**本机在 `e44c89f2` 上真实重跑该测试：**
  `test_actual_frozen_startup_storage_contracts ... ok; Ran 1 test in 11.156s; OK; exit 0`。
  因此该失败**不是产品缺陷**，也不需要新补丁。

### 4.8 `provider-dynamic`

- run 50432094071：`summary.status=PASS`，`trial/guest/run.json.status=PASS`，
  `terminal_failure=None`，serial 以 `V020_SIGNED_RESIDENT_ROLE a=0..` 正常收尾。
  旧 head run 50431434629 的 job 结论也是 success。**没有可做的失败分诊**；
  本报告未下载旧 head 的 provider-dynamic artifact（非失败，不需要）。

## 5. 根因与排除

### 5.1 COORD_OVERRUN 的机制（高置信度）

`account_coordination_gap` 在 **window 内 `kernel_coordination_spent` 超过 2,000,000 ns**
时返回 `Settlement{overrun:true}`，`Fault::Coordination{used:gap_actual, ended, crossed}`
⇒ `V020_SIGNED_RESIDENT_COORD_OVERRUN a=used b=ended c=crossed`（[role_budget_v0199.rs:296-365](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/crates/kernel-core/src/control_plane/role_budget_v0199.rs#L296-L365>)、[signed_resident.rs:1108-1118](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/kernel/src/arch/aarch64/production/signed_resident.rs#L1108-L1118>)、[`:4222-4232`](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/kernel/src/arch/aarch64/production/signed_resident.rs#L4222-L4232>)）。

在 `fcbf`（固定 1.5 ms headroom）下：

| case | window | gap 和 | console actual | 总账 | 超限 |
| --- | ---: | ---: | ---: | ---: | ---: |
| jit | 259 | 1,696,695 | 318,060 | 2,014,755 | 14,755 |
| jit-tombstone | 391 | 1,688,024 | 316,734 | 2,004,758 | 4,758 |
| provider | 397 | 1,722,408 | 313,581 | 2,035,989 | 35,989 |
| runtime-epoll | 419（→420） | 前缀 572,150；跨窗 gap 75,980；其余未知 | 328,187 | > 1,924,020 + 75,980 的早检超限；精确未知 | 未知（至少 75,980 的晚检不可能单独超） |
| runtime-fork-vm | 427 | 不可得（trace 饱和） | 187,221 | (2,000,000, 2,011,852] | 1–11,852 |

三个完整窗口里，**gap 需求本身已超过固定的 1.5 ms 预留**（余量 196,695 / 188,024 /
222,408），且 console 实际值又超过 `quota/4` 的 checkpoint 上界（与 L13 的
window-207 机制相同：console 实际 313–328 µs、fork-vm 187 µs，而 `quota/4`
约 54–99 µs）。
触发条件：慢 runner / 时序扰动使同窗 gap 需求升高（L13 已用同 kernel ELF 的
成功/失败 run 对照证实慢 runner 与 gap 需求 2× 的证据）；**不是** `fcbf` 新增的
内核语义回归（L13 §3.1；本 run 与旧 run 的 fork-vm/parallel kernel ELF 相同）。

### 5.2 排除的假设

- **媒体 Recovery 不足**：6 例都出现 `V020_SIGNED_BUSINESS_READY a=1 b=14 c=0`
  （serial L87）和 `V020_SIGNED_RESIDENT_BOOT`；`terminal_failure.phase` 都是
  `before_linux_retirement`（不是 media/capture 阶段）；没有 `MEDIA`/Recovery 的
  deadline/fault 标记。媒体预算行 `V020_SIGNED_MEDIA_BUDGET` 是聚合值（`a`=批次数，
  `b`=总 ns，`c`=每批 quota `RECOVERY_NS=8000000`；见 [signed_resident.rs:4424](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/kernel/src/arch/aarch64/production/signed_resident.rs#L4424>)），按
  `jit,jit-tombstone,runtime-fork-vm,runtime-parallel,runtime-epoll,provider` 顺序为
  a={473,737,808,303,789,749}、b={1.47,2.30,2.52,0.94,2.47,2.33} s；不是
  “b>c 即超限”。**排除**。
- **超时**：6 个 case 的 guest 命令都是 `COMPLETED rc=1`（不是 deadline kill），
  `timeout_seconds=60`/120 未触发；`qemu_exit=0`；`guest_result_status=FAIL` 由
  guest 自己提交的 SECURE_DEGRADED / exit 125 触发。**排除**。
- **KernelMetadata / 构建失败**：全部 6 例五步 prepare→unsigned→sign→signed→guest
  都 COMPLETED rc=0（`summary.json.commands`），signed build 成功；只有 serial 带
  `V0303_KERNEL_METADATA_CHARGE` 的 `runtime-parallel` 打印 `341,082 < 524,288`。**排除**。
- **`jit_last_error` 是末因**：它记录的 `native_errno=-13 (Again)` 是 VM JIT 请求的
  deadline/重试观察；`decode_jit_diagnostic` 明确说明“later successful retry
  intentionally leaves this slot unchanged”。jit 的 jit_last_error 在 fence 前
  ≈7.2 ms（25,968,592,672 → 25,975,765,008），jit-tombstone 在 fence 前 ≈67.2 ms
  （39,107,529,584 → 39,174,697,696），`stage` 是 register / metadata_gate 的
  正常预算返回；不能当 COORD 根因。**排除为末因**（保留为次生观察）。
- **provider 的 `scheduler_lock_unavailable` / runtime_wait**：stage 1、domain
  `NO_NATIVE_ERROR`、`raw_error=0`；源码注释明确“Lock contention is not an
  admission rejection: retain ... for the next charged owner turn”
  （[native_runtime.rs:1519-1530](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime.rs#L1519-L1530>)）；
  同 run 还有 trace 中的正常 gap/console 事件，末因是 39.766 s 的 COORD_OVERRUN。
  **排除为末因**。
- **`runtime-parallel` 是 COORD_OVERRUN**：无 UART COORD_OVERRUN、无
  `terminal_failure`；末 report `state=4`；`last_parent_dispatch.settled=1`；
  未见 `child_failure` 记录。**排除 CPU0 coordination 直接超限**（它可能是更早的
  某条并行 dispatch 结算失败，但这不是 COORD_OVERRUN 的 2 ms 上限）。
- **确定性内核回归**：同 kernel ELF（`58f0e387…`）旧 head `141aa336` 是 w496
  COORD_OVERRUN + state1，新 head `fcbf` 是 state4 + exit125；kernel 输入无差异
  ⇒ 不支持“新提交造成的新确定性回归”。

## 6. 与 L06 `f59bb5a9` 的关系（新证据 → 精确目标）

> `f59bb5a9`（`work/v0303-f02-gapfix-20261219` tip 的 `e44c89f2` 之上）是 L06
> 对“PR387 head2 残余 COORD_OVERRUN”的修复：adaptive gap high-water、非 dynamic
> profile 的 GENERAL dispatch 2⁄3 pacing、pending-retry 共享 backoff。**它不在
> run 50432094071 的 `fcbf` 构建里**；本报告的窗口是它的修复前基线。

1. **adaptive high-water 单独对这些窗口不生效**。`f59bb5a9` 把 console quota 的
   headroom 改成 `max(1.5 ms, gap_high_water_ns)`；`gap_high_water_ns` 是**已完成窗口**
   的 gap 高水位。本 run 的故障窗口之前，每个 case 的已完成窗口 gap 高水位都
   **小于 1.5 ms**：
   - jit：862,459（w258）；jit-tombstone：1,257,158（w390）；
   - provider：1,048,818（w396）；runtime-epoll：830,174（w6；w418=800,245）；
   - runtime-fork-vm 的 window 414–426 不可见（trace 饱和）；可见最大 846,341（w5）。
   ⇒ `max(1.5 ms, high_water)` 仍 = 1.5 ms，**这些窗口的 console quota 不会因
   adaptive 部分变小**。若 rerun 后这几窗仍 COORD_OVERRUN，不能归因于“adaptive
   high-water 没生效”，要看 2⁄3 pacing 与 pending-retry backoff。
2. **2⁄3 pacing 对三个完整窗口有希望的量化检查（乐观假设，未证明）**：以观测到的
   `kernel_coordination_spent` 首次达到 `2/3*2,000,000=1,333,333` 为界，其后的全部
   已观测 gap 合计为：

   | case | 首次 ≥2/3 阈值后剩余 gap | 阈值+剩余 gap | 距 2 ms 余量 |
   | --- | ---: | ---: | ---: |
   | jit | 652,650（24 个） | 1,985,983 | **14,017** |
   | jit-tombstone | 585,381（18 个） | 1,918,714 | 81,286 |
   | provider | 641,524（24 个） | 1,974,857 | 25,143 |

   即使在“阈值之后不再发新 GENERAL dispatch、剩余 gap 全部来自已在途 work”的
   乐观假设下，余量只有 **1.4–8.1 万 ns**（jit 最紧）；这只说明 2⁄3 pacing **有希望**
   覆盖，不足以宣称保证。**需要 rerun 验证**；如果仍越限，下一个精确目标就是
   `pace_dynamic_dispatch` 的 2⁄3 阈值 / pending-retry backoff 的实际效果。
3. **新发现：`runtime-epoll` 的 2 ms dispatch 超支是独立于 CPU0 的预算线**。
   - 证据：`ipc_first_stop`（window 419, cpu2, actor 258, sequence 400）
     `reserved_ns=2,000,000, actual_ns=2,123,172, error=5 (Budget),
     reason=FAILED_SETTLEMENT, over_budget=true`；`settled=2`、`last_report.state=2,
     exit_code=125`。
   - 代码链：`MAX_SLICE_NS=2_000_000`（[signed_business.rs:320](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/kernel/src/arch/aarch64/production/signed_business.rs#L320>)）→
     `scheduler.settle_dispatch` 的 `actual_ns > d.reserved_ns` 返回 `Error::Budget`
     （[scheduler.rs:1703](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/crates/prototype/src/domains/tasks/scheduler.rs#L1703>)、[`:1731`](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/crates/prototype/src/domains/tasks/scheduler.rs#L1731>)）→
     `settlement.rs:288-308` 记录 `ipc_first_stop`（[ipc.rs:160-187](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime/ipc.rs#L160-L187>)）
     并 `request_failed_dispatch` → `retain_arena_exit_error(125)` +
     `request_retirement`（[legacy_retirement.rs:42-67](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/kernel/src/arch/aarch64/production/signed_business/task_services/parallel/legacy_retirement.rs#L42-L67>)/group-arena 分支）。
   - **这是 L06 的 CPU0 修复不会覆盖的**：即便 CPU0 coordination 不再越限，这个
     “2 ms slice 内 actual 2.123 ms”的 `Error::Budget` 仍会触发
     `FAILED_SETTLEMENT` → 125。需要单独审查 epoll first-stop 的并行 turn：为什么
     `actual_ns` 超过 2 ms（超 123,172 ns），以及是否应在
     `dispatch_with_window_headroom` 里为该 stop 预留更多剩余额度/缩短 stop 工作。
4. **`runtime-parallel` 的观测盲区**：非 IPC 的 group-parallel trial 没有等价的
   `first_stop` 记录；`settle_dispatch` 的具体 `Error` 在仅 exit=125 的报告里丢失。
   同时 trace 4096 行在 window 238 饱和，serial 到最后 window 247。要在 rerun 前
   定位它，最小可执行修改是（**建议，未改产品**）：在
   `settlement.rs:288-310` 的 `Origin::Parallel && result.is_err()` 分支为
   **非 IPC 的 group-parallel** 也保留一个 `{cpu, thread, sequence, window,
   reserved_ns, actual_ns, error, settled}` 有界诊断（或复用/扩展
   `parallel_progress`）；并评估把 `CAPACITY=4096` 提到能覆盖最长失败 run 的值
   （但需计 `kernel_metadata_charge`）。在此之前，不能从本 run 推断
   runtime-parallel 的具体错误码。
5. **trace 饱和是这批失败诊断的共性问题**：runtime-fork-vm（止于 41.3027 s，
   window 413，故障 42.757 s）、runtime-epoll（止于 41.9138 s，故障 42.000 s）、
   runtime-parallel（止于 23.802 s，serial window 247）。`CAPACITY=4096` 在
   `signed_budget_trace.rs:10`，满后 `rows.get` 静默 return（`:230`）。
   对 late-window 失败，原始 trace 不能给出完整窗口总账。

## 7. 建议修复（只给建议，未改产品）

| 优先级 | 目标 | 位置 | 建议 |
| --- | --- | --- | --- |
| P0（已存在，待 rerun） | 残余 COORD_OVERRUN | `work/v0303-f02-gapfix-20261219` 的 `f59bb5a9`（[signed_resident.rs:3321-3336](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/kernel/src/arch/aarch64/production/signed_resident.rs#L3321-L3336>) 附近） | 先让 CI 在 `f59bb5a9` 上重跑本 5 例；重点验证 jit/tombstone/provider 的 2⁄3 pacing 后余量（上表 14k–81k ns 很紧）。**不要只依赖 adaptive high-water**（见 §6.1）。 |
| P0（新） | `runtime-epoll` 2 ms dispatch 超支 | `signed_business.rs:320`（`MAX_SLICE_NS`）、`scheduler.rs:1703/1731`；`ipc.rs:160-187`；`settlement.rs:288-308` | 单独审查 `ipc_first_stop`：window 419 的 CPU2/actor258 turn `actual=2,123,172 > reserved=2,000,000`。修 CPU0 gap 不会消掉它。优先查 epoll first-stop 路径的工作量/停止等待是否使 2 ms slice 超支；可能需要在调度 admission 里给 stop turn 留剩余预算，或缩短该 turn。 |
| P1 | `runtime-parallel` 125 定位 | `settlement.rs:288-310`；`linux_process.rs:313`；`legacy_retirement.rs:42-67` | 先加非 IPC group-parallel 的 first-failure 有界诊断（记录 `settle_dispatch` 的 Error/sequence/window/actual），再据实修；不要盲改 125 保守关闭语义。 |
| P1 | 诊断能力 | `signed_budget_trace.rs:10/230` | 评估 trace 容量/覆盖 late-window 或失败时另存后续窗口（不能挤占 `kernel_metadata_charge`）；并保留本报告的窗口重放脚本/证据到长期证据目录（当前只在 MacData tmp）。 |
| P2 | 已修勿重复 | `tests/host/test_process_vm_owner.py` | `0ae29256` 已修 `GROUPS`→`MAX_GROUPS`/`D02Profile`；本机已验证通过。 |

## 8. 验证计划（rerun 后的判据）

1. 在 `f59bb5a9`+（gapfix 最新）重跑 `Native owner executors`；核对 run head/artifact
   digest 与本次不同、`source_commit` 一致。
2. 对 `jit`/`jit-tombstone`/`provider`/`runtime-fork-vm`：
   - 期望 `summary.status=PASS` 且 serial 无 `V020_SIGNED_RESIDENT_COORD_OVERRUN`/`SECURE_DEGRADED`；
   - 若再失败，读 `failure-cpu0-budget-trace.bin`，确认窗口 `kernel_coordination_spent`
     峰值、gap 和、console actual，并复算是否达到 2/3 阈值后的剩余 gap > 余量。
3. 对 `runtime-epoll`：除 COORD 外，还要确认
   `native_observations.ipc_first_stop` 不存在或 `over_budget=false`；
   `diagnostic.settled` 不为 2；`last_report.exit_code==0`。如果 COORD 消失但仍有
   2 ms dispatch 超支，说明 CPU0 修复不足以关闭该 case。
4. 对 `runtime-parallel`：确认 `last_report.exit_code==0` 且 `state=4`；若仍 125，
   先用新增 first-failure 诊断确定 Error 与 window，再定位。
5. 对 `host-contracts`：`git cyx-run` 的完整 `native-methods.log` 应 0 error；
   至少复跑 §2.3 单测（本次已 OK）。
6. 可选确定性 host 测试（未新增）：将 §4.1–4.3 的窗口事件序列（gap 值 + console
   actual）固化为 fixture，用 `tests/host/test_signed_console_retry.py` 的
   `source_program` 抽真实 `Cpu0BudgetLedger`/`console_turn_quota` 重放，断言
   2,014,755 / 2,004,758 / 2,035,989 与超限。本次未提交该测试，避免把
   tmp 证据依赖带入 CI。

## 9. 证据哈希与路径

全部在 `/Volumes/MacData/CyxiaOS/v0.30.3/tmp/l17-native-triage-20261219/artifacts/`
（临时目录；scripts `remote_zip_extract.py` 同父目录）。

| case | artifact id | zip sha256（GitHub digest，均未过期） | serial sha256 | run.json sha256 | trace sha256 |
| --- | ---: | --- | --- | --- | --- |
| jit | 17286413680 | `a67e0b9c976c86aa3ee201ff54be4136bacae8e7abbea65a06ed178de3f3e6b7` | `25311ef0…96ab0f` | `ee3dc1ab…5a9c92` | `0ba85b70…1941bb` |
| jit-tombstone | 17287245076 | `63cec2673207de5c3a48315b664c2d79a2a993bc17762e2cdda58610d3957d12` | `cbf6e446…dcb750` | `728ffa5e…76c2bd` | `6d71f8d8…039f25` |
| runtime-fork-vm | 17286239305 | `713fc951b8515ec7a6d949925c045faa376392aae33107708d0bea2771923606` | `7802162e…be89b0` | `9b746336…076ffaa` | `318d8381…b706ca8d` |
| runtime-parallel | 17286835935 | `f47c8bdc0abc3f11ccda3ad5f46b83f52e56695ca1a9d8eb3cd96f29d0562ce0` | `902ada93…c08dbf3` | `31150dd0…8d0414bd` | `a1654d44…634a39f7` |
| runtime-epoll | 17287176193 | `4cef08b55edc4741a5c5c69f4612ed4af199c5ee34ac06e4ec2fb9f10004856c` | `377e6e98…218a973` | `89e0438e…0366e924` | `a9f796f9…4aa8605e` |
| provider | 17286526940 | `463a8c7cd4e865d3de2f20845a0b2172fa4b7dee7c3116087cea27158b9de07c` | `3b06ec74…c1708b` | `14729e24…466c6879` | `bbdae5f1…384f9336` |
| provider-dynamic（PASS 对照） | 17286930861 | `fe1f80c9e0d6ceaf2c889086a486a51363f404f8bc833c6f904fc9dc94cb76b5` | `5d4b0318…63e67` | `5b6c06b2…5e7cbd` | — |
| host | 17287320405 | `47a841470f89fda6d400efc69e68f6c4bbf79d0c545d9c9bacdab6fc86284ce2` | — | — | — |

（完整 SHA-256 可在脚本重新计算；本表缩写只为排版。`host.zip` 本地实测哈希与 API
digest 相同。）证据对：
`artifacts/<case>-art/trial/guest/{serial.txt,run.json,failure-cpu0-budget-trace.bin}`、
`trial/summary.json`；旧 head 对照 `artifacts/old-runtime-parallel-art/`
（artifact 17286915194，kernel sha `58f0e387…`，serial 含 w496 COORD_OVERRUN）。
`host` 证据在 `artifacts/host-art/native-methods.log`（失败 traceback L2118–L2140）。

## 10. 未验证边界 / 未知

- **没有本机重跑 QEMU 原生 trial**；结论基于 `fcbf` 的原始 artifacts + 源码锚点，
  不是对 gapfix 最新 tip 的 PASS/FAIL 判定。
- trace 是 **unsealed 失败诊断**（`authoritative=false`），重放只解释失败，不是
  verifier 的正式证据；`kernel_coordination_spent` 由手工规则重建，已在 3 个完整
  窗口用 quota 恒等式 + serial a/b 交叉校验，但不是原 ledger 的逐指令执行。
- `runtime-fork-vm`（trace 4096 行在 window 413 饱和）与 `runtime-epoll`（止于
  41.9138 s）的 **完整窗口总账未知**；已给出的范围/下界是推导值，不是实测总量。
  `runtime-epoll` 里 2 ms dispatch 超支与 4 ms 后的 COORD_OVERRUN 的因果关系
  尚不能从工件唯一证明（只能确认两者同窗、时间相邻、各自超限）。
- `runtime-parallel` 的 **具体触发点未知**：`exit_code=125` 的保守关闭来源
  可能是 dispatch 结算失败（`Error::Budget` 等）或 auth/unknown-dispatch 的
  `close()`；没有 `child_failure`/`first_stop` 记录，trace 截断在故障前。
  `jit_last_error`/`runtime_admission_last_error` 只是 retry 观察，不证明后续重试成功。
- 没有对 `provider-dynamic` 旧 head 做 artifact 级对照（两 run 都是 success）；
  没有对 `runtime-arena`/`thread`/`continuation`/`fork` 等成功 case 做独立 PASS 审计。
- 未对成功路径的窗口 trace 做对比（成功不保存 `failure-cpu0-budget-trace.bin`）。
- 未执行 `f59bb5a9` 上的 QEMU rerun；§6.2 的“阈值后剩余 gap”是乐观上界模型，
  不是修复已通过的证据；余量只有 14k–81k ns，必须实测。
- 未新增 host 测试（§8.6 为可选建议）。

## 11. Follow-up（2026-12-19）：非 IPC parallel settlement 误差的可观测性

按 lead follow-up 授权，只增加有界观测，不改调度/停止/预算/`FAILED_SETTLEMENT`→125
语义；本 follow-up 由 `work/v0303-f02-native-triage-20261219` 上的独立 commit 交付。

### 11.1 实现

- 新增
  [`kernel/src/arch/aarch64/production/signed_business/task_services/parallel/settlement_failure.rs`](/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/kernel/src/arch/aarch64/production/signed_business/task_services/parallel/settlement_failure.rs)：
  静态、`#[used]`/export 的 `V0303_NATIVE_PARALLEL_SETTLEMENT_DIAGNOSTIC`（16 × u64 = 128 B）。
  state 0=空、1=未完成写、2=发布；首个失败 claim 成功者永久拥有样本（与既有
  child-failure/fork-observation 的首样本模式一致）。字段（word）：
  `state, magic=0x4359585053455431, version=1, cpu, thread_id, thread_generation,
  sequence, window, reserved_ns, actual_ns, error(＝cyxia_prototype::domains::Error
  的原始判别值), settled(2=rejected), reserved_0..3`。写路径只有原子 store/CAS，
  无分配、格式化、锁、调度器查询、重试或等待；`METADATA_BYTES=128` 并计入
  `parallel::METADATA_BYTES` → `NATIVE_OWNER_METADATA_BYTES` →
  `OWNER_CONTEXT_METADATA_BYTES` → `kernel_metadata_charge`。
- 只在 `v0303-group-parallel-trial` 且 `not(v0303-group-arena-trial)` 编译
  （即 `runtime-parallel` 与 `runtime-fork-vm` 两个非 IPC 组合）；`runtime-epoll`
  保留原有 `ipc_first_stop`，`runtime-arena`/`runtime-epoll` 不增加字节。
- [`settlement.rs`](/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/kernel/src/arch/aarch64/production/signed_business/settlement.rs)
  `apply` 的 `Origin::Parallel && result.is_err()` 分支：在 `request_failed_dispatch`
  /`request_retirement` 之前（以及 IPC 的 `ipc::settlement_failed` 之前）调用
  `record_settlement_failure(request.dispatch, error, request.cost_ns)`。
  `result` 仍按原值返回；`quarantine`、`request_failed_dispatch` 路由与 125 路径
  完全不变。
- [`tools/native_owner_native_ci.py`](/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-native-triage-20261219/tools/native_owner_native_ci.py)
  新增 `PARALLEL_SETTLEMENT_FIELDS`、`TASKS_ERROR_NAMES`、
  `decode_parallel_settlement_diagnostic`；`runtime-parallel` 与 `runtime-fork-vm`
  的 `extra_reports` 增加 optional `parallel-settlement-diagnostic`
  （`V0303_NATIVE_PARALLEL_SETTLEMENT_DIAGNOSTIC`, 128），`observations` 输出
  `parallel_settlement_failure`。缺失/撕裂记录只记 `decode_error`，不改变任何
  protected verdict。
- 回归测试：`tests/host/test_native_owner_parallel_ci.py` 新增 7 个方法
  （decoder、workload wiring、真实 `settlement::apply` + 真实 `Scheduler.settle_dispatch`
  的 host harness，含“移除 record 后同一 Budget error/路由/成功不变”与“改 raw error
  不影响返回 error”的反事实对照）；`tests/host/native_legacy_recovery_harness.rs.in`
  只补一个 no-op `record_settlement_failure` 让既有 group-parallel harness 继续编译
  （其断言未变）。

### 11.2 本机执行（工作树 `.../work-v0303-f02-native-triage-20261219`）

| 命令 | 退出码 | 结果摘要 |
| --- | ---: | --- |
| `git cyx-run python3 -B -m unittest -v tests.host.test_native_owner_parallel_ci` | 0 | **Ran 11 tests OK**（4 旧 + 7 新） |
| `git cyx-run python3 -B -m unittest -v tests.host.test_native_legacy_recovery` | 0 | **Ran 5 tests OK**（负向对照按预期以 101 panic） |
| `git cyx-run python3 -B -m unittest -v tests.host.test_native_owner_native_ci tests.host.test_native_fork_observation tests.host.test_native_owner_arena_fixture tests.host.test_native_owner_ipc_fixture tests.host.test_native_owner_ci_inputs` | 0 | 与前次 combined 同批通过；`test_native_owner_epoll_fixture` 的两个 setUpClass 因本机无 clang/ld.lld 而未能构建（环境前置，非本改动） |
| 24 模块 group-parallel 相关 host batch | 1 | Ran 186 tests；4 fail + 1 error 均为环境前置缺失（`unique current POSIX artifact identity missing`、`missing exact current library cyxia_driver_pl011`），未进入被测代码；其余 180 通过、1 skip |
| `CYXIA_STARTUP_CATALOG_DIR=<runtime-parallel fixture catalog> git cyx-run cargo check --locked --offline -p cyxia-kernel --target aarch64-unknown-none-softfloat --features v0303-group-parallel-trial --target-dir .../l17-target` | 0 | Finished；新增 record 路径在该 feature 下编译通过 |
| 同上，`--features v0303-native-fork-vm-trial` + fork-vm fixture catalog | 0 | Finished；含 `kernel_metadata_charge` 的 const assert 通过（+128 B 后仍 ≤ 524,288） |
| `git cyx-run cargo fmt --all -- --check`；`git diff --check` | 0 | clean |
| `git cyx-run python3 -B -m unittest -v tests.host.test_chromium_binding_freshness` | 1 | **预存在**：`e44c89f2` 已使 `file_owner/client_read.rs` 的绑定 SHA 漂移；本 follow-up 又使 `ports/chromium/sandbox_profiles.json` 中 `settlement.rs` 的 SHA 过期（旧 `be497cac…` → 当前 `ef154a87…`）。此测试不在 native-owner host-contracts 命令内，但 Chromium port foundation 会受影响；**未在本次授权范围内改 profile bindings**，需由 rebind owner 处理；新增 `parallel/settlement_failure.rs` 目前不在 `REFERENCE_SOURCES`。 |

元数据预算：旧 run artifact ELF 的 `V0303_KERNEL_METADATA_REPORT` 实测
`runtime-fork-vm=502,210`，`runtime-parallel` serial 的
`V0303_KERNEL_METADATA_CHARGE a=341,082`；+128 B 后分别 502,338 / 341,210，
均 < 524,288；fork-vm 组合的 const assert 已被 cargo check 实际编译通过。

### 11.3 残余与 L05 epoll 补充

- 记录是 **首个** 非 IPC parallel settlement failure 的单样本；不是完整事件序列，
  也不证明后续重试成功；它不改变任何 verdict。
- 未在本机重跑 QEMU，也未生成新的 native artifact；`cargo check` 是编译级证据，
  host harness 是 host 级证据；最终仍需 native rerun。
- L05 的独立后续分析（`work/v0303-f02-forkvm-retire-20261219` 的
  `docs/implementation/f02-runtime-epoll-dispatch-overrun-20261219.md`，commit
  `2798fc4b`）补充了 §4.4/§6.3 的触发点：失败 turn 是 **browser 首次 page-fault /
  forced-stop turn**，不是 timer expiry（`faults=1, syscalls=1, last_esr=0x92000005,
  last_far=0x2000000000`；`actual−(reserved−margin)=623,172 > 500,000`，超 123,172）。
  这支持“2 ms dispatch 超支与 CPU0 COORD_OVERRUN 是两条预算线”的判断，并给出
  候选方向（2.75 ms 的显式 stop/fault 预留或把 `resume_parallel_fault` 拆成两个
  paid turns）；本 follow-up 未改 stop/budget 语义。
