# F02 L13 Linux process 原生失败复核：window 207 CPU0 COORD_OVERRUN

> 结论（高置信度）：run 50432094166 的 Linux process native trial 失败**不是超时、不是媒体 Recovery 不足、也不是 head diff 引入的确定性回归**。它是 L06 console headroom 修复后的**残余 COORD_OVERRUN**：business/settlement 阶段单个 100 ms 窗口的连续 EL1 coordination gap 需求达到 1,680,970 ns，超过 L06 固定预留的 `CONSOLE_GAP_HEADROOM_NS = 1,500,000 ns`；window 207 中 gap 1,680,970 + console 实际 323,151 = **2,004,121 ns > `KERNEL_COORDINATION_LIMIT_NS` 2,000,000 ns**（超 4,121 ns），最后 5,517 ns 的 gap 触发 `V020_SIGNED_RESIDENT_COORD_OVERRUN a=5517 b=20784661616 c=0` → fence → `SECURE_DEGRADED`。
>
> 复现资产：新增 [tests/host/f02_linux_trial_coord_window207.json](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/tests/host/f02_linux_trial_coord_window207.json>)（captured 57 个事件）和 [tests/host/test_f02_linux_trial_coord_overrun.py](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/tests/host/test_f02_linux_trial_coord_overrun.py>)（在真实 `Cpu0BudgetLedger` + 真实 `console_turn_quota` 上确定性回放）。
>
> 修复建议（给 L06，未改产品源码）：`console_turn_quota` 的固定 1.5 ms gap headroom 应按**同 run 已观测窗口 gap 高水位**动态计算（并同步修正 L06 replay harness 把 console debit 截断到 `quota - quota/4` 的乐观模型）。精确位置与语义见 §6。

## 1. 症状 / 影响 / 范围

### 1.1 可观察症状

| 项 | 值 | 来源 |
|---|---|---|
| run | `50432094166` Linux process native trial，conclusion `failure` | `gh api repos/cyllor/CyxiaOS/actions/runs/50432094166` |
| job | `155607831086` `linux-process-native`，02:31:16Z → 02:36:50Z | `gh api .../actions/jobs/155607831086` |
| 被跑 head | `fcbf724fe087e253ffad3cf1731f0230f2572632`（PR 387 `work/v0303-f02-gapfix-20261219`） | run 元数据 |
| CI merge commit | `2603197185bb3b8bf281f8837e8ae815108fd5aa`（= GITHUB_SHA / `--expected-commit`） | artifact 名 + `summary.json.source_commit` |
| PR base | `a58d48a1d9a3de0e92074f1e567804df4a60a16d` | run 的 `pull_requests[0].base.sha` |
| driver | exit 1；`summary.json` `status=FAIL` / `error="guest failed; see retained command logs"` | [job log:3359](/tmp/pr387_head2_linuxnew.log#L3359)、artifact `trial/summary.json` |
| guest | `status=FAIL`，`error="guest reported SECURE_DEGRADED during stopped_uart_capture"`，`validated_uart_frame=true` | artifact `trial/guest/run.json` |
| 时间预算 | `timeout_seconds=60`，`qemu_exit=0`，`guest_execution=true`，`transport={frames:49, lost:0, corrupt:0, pending_bytes:0}` | `run.json` |
| 故障时刻 | 20,784,661,616 ns（≈20.78 s） | trace 最后一行 wall；serial 的 `b` |
| serial 末尾 | `V020_SIGNED_RESIDENT_COORD_OVERRUN a=5517 b=20784661616 c=0` → `V020_STARTUP state=SECURE_DEGRADED reason=signed_roles_fenced command=status` | [serial.txt](</Volumes/MacData/CyxiaOS/v0.30.3/tmp/l13-run50432094166/art/trial/guest/serial.txt>) |

**实际结果**：guest 在 workload 中途（report `syscalls=18/27`、`faults=7/11`、`pending_resumes=35`，`state=4`，`exit_code=125`，`request_id=12`）触发 CPU0 coordination overrun，被 fence 为 `SECURE_DEGRADED`，没有取得 Linux process trial 的 PASS 原生证据。

**预期结果**：`tools/linux_process_native_ci.py` 的 `check_run` 要求 `result.status == "PASS"`、`report == verified`、`qemu_exit == 0`、workload contract 全部满足，才允许 artifact 作为 Linux process trial 证据（[linux_process_native_ci.py:123-160](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/tools/linux_process_native_ci.py#L123-L160>)）。

### 1.2 范围与身份

- 工作树：`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219`，分支 `work/v0303-f02-linux-trial-20261219`，当前 HEAD `0ae29256`（run 实际 head 为 `fcbf724f`，多出的 `0ae29256` 只是 host harness 测试改动）。
- 架构/feature：aarch64 QEMU；`v0303-linux-process-trial`（= `v0303-linux-vm-trial` + `v020-production` + `cyxia-kernel-core/v0303-linux-process-trial`，见 [kernel/Cargo.toml:101](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/kernel/Cargo.toml#L101>)）。
- 输入身份：kernel ELF `1154a7f75c498b6655fc9b35c25feb50155fcd2e9748314c099d72a5b09592d5`（2,404,600 B），QEMU `e0d6705a560ce196c3fed5ddad9bef4a37983b92803e14972e618b6ae2d032a1`，fixture/judge `c80fc522...`；`run_sha256=35883450...`；artifact `linux-process-native-2603197185bb3b8bf281f8837e8ae815108fd5aa-1`（id `17287260647`，42,740,466 B，zip sha256 `53deae2e9dc830a057f3c7f5bb704c7c8c1e6637b6d6356a91678add7f749837`）。
- 对照成功 run：`50431434540`，head `141aa336dab75724695eccd2abfb6fd313d48721`，merge commit `11badb12c98bd8cc080e8efa55b19c9af6bd3975`，base 同为 `a58d48a1`，conclusion `success`，用的 kernel head 与本题只差 3 个格式化/digest commit。

> 证据落盘：本报告所有解码读的提取目录在 `/Volumes/MacData/CyxiaOS/v0.30.3/tmp/l13-run50432094166/art`（同一 artifact 的另一份 lead 提取在 `/tmp/pr387_head2_linux_art`）；成功 run 的 job log 在 `/Volumes/MacData/CyxiaOS/v0.30.3/tmp/l13-run50432094166/prev.clean.log`。

## 2. 复现

### 2.1 最小、确定性复现（host，无需 QEMU）

```bash
cd /Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219
git cyx-run python3 -B -m unittest tests.host.test_f02_linux_trial_coord_overrun -v
# Ran 3 tests ... OK   (2026-12-19 本机执行；含 4 个生成 Rust 测试的 --test 运行)
git cyx-run python3 -B -m unittest tests.host.test_signed_console_retry -v
# Ran 1 test ... OK    (既有 L06 harness 未受影响)
```

复现方法：把 run 50432094166 artifact 的 `trial/guest/failure-cpu0-budget-trace.bin` 中 **window 207 的 56 个 gap + 1 个 console 事件**按原顺序抽出为 fixture；用 `tests/host/test_signed_console_retry.py` 的 `source_program()` 从**当前产品源码**抽真实 `Cpu0BudgetLedger` / `console_turn_quota`，编译成 Rust `--test` 后在真实账本上逐事件回放。测试断言：

1. window 207 在 captured console actual=323,151 下 `kernel_coordination_spent=2,004,121` 且 overrun（复现）；
2. 当前 L06 harness 的 `actual.min(quota - quota / 4)` 模型得到 1,974,499、**不报** overrun（解释为什么既有测试没抓到）；
3. window 207 的 gap 合计 1,680,970 > `CONSOLE_GAP_HEADROOM_NS` 1,500,000，且 console actual 323,151 超过 checkpoint 上界 293,529；
4. 用 window 206 实测 gap 高水位 1,847,991 作 headroom 时，window 207 console 被 defer（quota 43,380 < MIN 125,000），gap-only=1,680,970 不越线。

### 2.2 记录不能替代的部分

- 没有在本机重跑 QEMU 原生 trial（需要 Linux 上的 QEMU 10.2.2 构建与 35 MB 编译构建；且本轮证据已由 artifact 固定）。**原生重跑未做**。
- trace 是 unsealed 的失败诊断（`failure_budget_trace.authoritative=false`），不能作为成功 verifier 的输入；它只能支持“为什么失败”的机制判断。

### 2.3 解码方法与可复核性（关键校验）

`signed_budget_trace.rs` 的布局（[signed_budget_trace.rs:13-29](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/kernel/src/arch/aarch64/production/signed_budget_trace.rs#L13-L29>), [:226-282](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/kernel/src/arch/aarch64/production/signed_budget_trace.rs#L226-L282>)）：

- `DENSE_FRAMES`（`cyxia_startup_catalog` + `prototype-memory`）→ `VERSION=3`，**22 个 u64 header**（176 B）+ 最多 4096 行 × **8 个 u64**（64 B）；`V020_SIGNED_CPU_BUDGET_TRACE` 静止区 266,240 B。
- header 字段：`[0]=MAGIC, [1]=VERSION, [2]=count, [3]=origin.wall, [4]=origin.cpu_tick, [5]=origin.before, [6]=boot_epoch, [7]=phase_start, [8]=phase_end, [9..13]=sealed endpoint, [14..20]=lifetime classes, [20]=frame_start, [21]=frame_end`。
- 本 artifact 的 header 未 seal（guest 在 overrun 时直接 fence，没走到 `seal()`）：`magic=0, version=0, count=0`，但 `[3..9]=18,591,408 / 12,659 / 18,565,200 / 1 / 29 / 1894` 与 `[20],[21]=1,22` 已写入。行区从偏移 176 起，**连续 2083 行非零**（到 176+2083×64=133,488），其后全零；`sha256=7a85b3737becdc86464e3bb520120e0f227d3861342424a3b929415999167993`。
- 行字段 `<8Q>`：`end_wall, cpu_tick, quota, deadline, scope, before, actor_id, generation`。`scope==0` 是 continuous EL1 coordination gap；否则 `category=(scope&0xff)-1, actor=(scope>>8)&0xff, domain=(scope>>16)&0xffff, returned=scope>>32`。
- **独立锚点校验**：row0 的 `tick−origin_tick = 1,747,066−12,659 = 1,734,407` 与 serial `V020_SIGNED_RESIDENT_RECOVERY a=0 b=1734407 c=8000000` 完全一致；row2082 的 `tick−prev_tick = 5,517` 与 serial `a=5517` 一致，`end_wall=20,784,661,616` 与 serial `b=20784661616` 一致，`c=0` 与 `start//WINDOW == (end-1)//WINDOW` 一致。解码语义不是猜的。
- 账本回放规则对齐 [role_budget_v0199.rs:296-365](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/crates/kernel-core/src/control_plane/role_budget_v0199.rs#L296-L365>)（`account_coordination_gap`：`early` 检查 start window、`enter_window(end-1)` 后 `late` 检查 ending window，再同时加到 `spent[Coordination]` 与 `kernel_coordination_spent`）与 [:913-916](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/crates/kernel-core/src/control_plane/role_budget_v0199.rs#L913-L916>)（`settle` 时**只有 class=Coordination 且 role_index=None 的 EL1 grant** 才加 `kernel_coordination_spent`；Supervisor role grant 不加）。

## 3. 时间线 / 证据（按 trace wall）

| 时间（wall ns） | 观察 | 判定 |
|---|---|---|
| 18,591,408 | trace origin：`origin.wall=18.591s`，`phase_start=29`，`frame_start=1`，`frame_end=22` | 观察 |
| 20.60–20.70 s | window **206**：35 个 gap 共 **1,847,991**；其中末尾 61,258 的 gap 跨界，被 `account_coordination_gap` 的 early check 记到旧窗 → 206 的 `kernel_coordination_spent` 最高 **1,909,249**（离 2,000,000 仅 90,751），**本窗无 console grant** | 回放得出 |
| 20,700,105,552 | row 2008 跨界 gap 结束；`enter_window(207)` 后 kc 从 0 重新计为 **61,258** | 回放 |
| 20,700,156,544 | row 2009 gap 30,105 → kc **91,363** | 回放 |
| 20,701,554,176 | row 2010：Supervisor role grant（scope=`0x200000804`：class Coordination, actor slot 8, aid=11 gen=1, quota 500,000, returned 2），actual 244,104 **不计入 kc**（role_index=Some） | 回放 |
| 20,701,590,352 | row 2011 gap 17,266 → kc **108,629**；此刻 `console_turn_quota`：`2,000,000−108,629−1,500,000 = 391,371` | 回放，与 trace 的 quota 字段一致 |
| 20,701,590,352→20,703,235,008 | row 2012：**console EL1 grant**（scope=`0x4`→class Coordination, actor 0, quota **391,371**，actual **323,151**）；`settle` 把它加进 kc → **431,780** | 回放 |
| 20,703,235,008→20,784,653,792 | 53 个 gap 合计 **1,572,341**；其间 17 个 `scope=0x5`（class Recovery，quota=100,000）的 settlement grant（均不计入 kc） | 回放 |
| 20,784,653,792→20,784,661,616 | row 2082：最后一个 gap，actual **5,517** → kc **2,004,121 > 2,000,000** → `Settlement{overrun:true}` → `Fault::Coordination{used:5517, ended:20784661616, crossed:false}` | 回放 + serial |
| 之后 | `V020_SIGNED_RESIDENT_COORD_OVERRUN a=5517 b=20784661616 c=0` → fence → `V020_STARTUP state=SECURE_DEGRADED reason=signed_roles_fenced command=status`；`run.json` `terminal_failure.phase=stopped_uart_capture` | 观察 |

window 207 总账（回放）：`2,490,741 ns = Coordination 2,248,225 (gap 1,680,970 + console 323,151 + Supervisor role 244,104) + Recovery 242,516`；其余 class 0。`kernel_coordination_spent` 只含 gap + EL1 console，故 2,004,121。

window 206 与 207 的 gap 行数：206 = 35；207 = 56（其中 1 个是从 window 206 跨界进入的 61,258 ns；window 207 的 gap 合计 1,680,970 已含该跨界 gap）。window 207 另有 17 个 quota=100,000 的 Recovery grant（`settle_pending_business` 的 `SETTLEMENT_CPU_NS`，[signed_resident.rs:2625-2660](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/kernel/src/arch/aarch64/production/signed_resident.rs#L2625-L2660>)）、1 个 Supervisor Coordination grant（quota 500,000）与 1 个 console grant。Role grant 和 Recovery grant 都**不**加 `kernel_coordination_spent`。

关键代码锚点：

- 预算常量：[role_budget_v0199.rs:17](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/crates/kernel-core/src/control_plane/role_budget_v0199.rs#L17>) `KERNEL_COORDINATION_LIMIT_NS = 2_000_000`；[:18-21](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/crates/kernel-core/src/control_plane/role_budget_v0199.rs#L18-L21>) `CLASS_LIMITS[Coordination]=8_000_000` 未触顶（2.25 ms）。
- L06 headroom 常量与注释：[signed_resident.rs:166-179](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/kernel/src/arch/aarch64/production/signed_resident.rs#L166-L179>)：`CONSOLE_TURN_NS=1_000_000`、`CONSOLE_GAP_HEADROOM_NS = KERNEL_COORDINATION_LIMIT_NS * 3 / 4`、`MIN_CONSOLE_TURN_NS = CONSOLE_TURN_NS / 8 = 125_000`。
- 配额公式：[signed_resident.rs:3321-3336](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/kernel/src/arch/aarch64/production/signed_resident.rs#L3321-L3336>)。
- 准入调用：[signed_resident.rs:3627-3639](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/kernel/src/arch/aarch64/production/signed_resident.rs#L3627-L3639>)。
- console checkpoint margin：`quota/4`：[console_turn.rs:90-95](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/kernel/src/arch/aarch64/production/signed_resident/console_turn.rs#L90-L95>)；注释明确 “Check-before-MMIO cannot bound one device primitive's worst-case duration”。
- gap 的结算：[signed_resident.rs:1108-1118](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/kernel/src/arch/aarch64/production/signed_resident.rs#L1108-L1118>)、`sample_gap` [:1333-1352](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/kernel/src/arch/aarch64/production/signed_resident.rs#L1333-L1352>)、`Fault::Coordination` 上报 [:4222-4232](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/kernel/src/arch/aarch64/production/signed_resident.rs#L4222-L4232>)。

### 3.1 与 (旧) 成功 run 的差异证明（不是代码回归）

- `gh api repos/cyllor/CyxiaOS/compare/11badb12...26031971...` → 两个 CI merge commit 之间只改 7 个文件：`d02_owner_v0199.rs`（4+/7−，纯 rustfmt/import 重排）、`docs/design/v0.30.3/{SHA256SUMS.txt,manifest.json,verification/browser/profile_binding_candidates.json}`、`ports/chromium/{profile_binding_candidates.json,sandbox_profiles.json,upstream.lock.json}`（digest 重绑）。**没有 kernel / signed_resident / console / ledger 语义改动**。本地 `git diff 141aa336..fcbf724f` 给出同一结论（36+/39−，共 7 文件）。
- 两次 run 的 base 都是 `a58d48a1`；故两个 merge 的差异 = `141aa336..fcbf724f` 的差异。
- 对照：成功 run `50431434540` head `141aa336`、merge `11badb12`，同一 base、同一 `linux_process_native_ci.py` / fixture 源（`sandbox_profiles/upstream.lock` 与 kernel 无关）；driver 48.5 s（02:29:13.7→02:30:02.2）PASS；失败 run driver 60.08 s（02:35:42.0→02:36:42.1）FAIL。
- 成功 artifact 已下载并核对：**signed kernel ELF 逐字节相同**（`1154a7f7…592d5`，2,404,600 B），3144 项 `source-inputs.json` 中仅 4 项不同（`d02_owner_v0199.rs` + 3 个 `ports/chromium` digest 文件），`kernel/` 0 项不同。详见 §3.2。

### 3.2 成功 run 对照（成功 artifact 17286720723，已下载）

成功 artifact `linux-process-native-11badb12...-1` 已下载并解压到 `/Volumes/MacData/CyxiaOS/v0.30.3/tmp/l13-run50432094166/prev/`。对照：

| 项 | 成功 50431434540 | 失败 50432094166 | 判定 |
|---|---|---|---|
| PR head / CI merge | `141aa336` / `11badb12` | `fcbf724f` / `26031971` | 同 base `a58d48a1` |
| signed kernel ELF | `1154a7f75c498b6655fc9b35c25feb50155fcd2e9748314c099d72a5b09592d5`，2,404,600 B | **同左，逐字节相同** | 不是代码回归 |
| unsigned kernel ELF | `0919788c0a3f2bb541c0ac26338057a65822389b5e6f57db3d8084d841415bbc` | **同左** | 相同 |
| `source-inputs.json` | 3144 项 | 3144 项；**仅 4 项不同**（`d02_owner_v0199.rs` rustfmt + `ports/chromium/{profile_binding_candidates,sandbox_profiles,upstream.lock}`）；`kernel/` 0 项不同 | 无产品语义差异 |
| rustc / cargo / clang | 同 sha | 同 sha | 同工具链 |
| QEMU binary | `558a7921…4556`，116,723,656 B | `e0d6705a…32a1`，116,723,304 B | **源/patch/clang lock 相同，binary 不同（−352 B）**；`qemu-source.json` 只差 `binary_sha256` |
| guest 最终状态 | PASS：syscalls 27，faults 14，pending_resumes 49，exit_code 0，request_id 20 | FAIL：syscalls 18，faults 7，pending_resumes 35，exit_code 125，request_id 12 | |
| `diagnostic.finished_ns` | 10,434,667,104（10.43 s） | 20,784,481,328（20.78 s） | 失败 run 慢 ~2× |
| `V020_SIGNED_MEDIA_BUDGET` | a=164, b=502,595,939 | a=371, b=1,150,098,870 | **batch 2.26×、ns 2.29×** |
| `W11_MEDIA_IO_SLOW_50MS` | 551 | 1273 | 2.31× |
| `W11_MEDIA_IO_MAX_LATENCY_US` | 91,816（b=612） | 99,827（b=435） | |
| `V020_SIGNED_FRAME_META_BUDGET` | 15,384,392 | 17,337,598 | +12.7% |
| `V020_SIGNED_BUSINESS_ENTROPY` | 796,895 | 1,263,689 | +58.6% |
| serial 尾部 | `BOOT` 后 8 条 `V020_SIGNED_RESIDENT_ROLE a=0..7` 全部输出 | `BOOT` 后立即 `COORD_OVERRUN` | |
| 成功路径 CPU0 trace | **不保存**（`guest/` 9 个文件；`run.json` 无 `failure_budget_trace`；无 `cpu0-budget-trace.bin`） | `guest/` 18 个文件，含 `failure-cpu0-budget-trace.bin` | 成功路径无法逐窗对比 |

结论：
- **kernel ELF 与 kernel 源码输入逐字节相同** → 失败不是新代码引入的确定性回归；同一内核二进制在一次运行 PASS、另一次 FAIL。
- 失败 run 的媒体 I/O 约为成功的 2.3×、整体进度约 2× 慢（10.43 s 完成 27/27 syscalls vs 20.78 s 才 18/27），说明该 runner 更慢/更受扰动。**1.5 ms 固定 headroom 在慢 runner 上不稳**。
- QEMU binary 不同（同 source/patch/clang-lock 同 digest、仅 binary + 352 B 差）可能是重建的非确定性（build-id/构建顺序）；driver 只 pin 源/补丁/工具链并逐 run 校验 binary sha，两次 run 各自通过。**不能排除它对速度/时序的影响，也不能归因于它（未知）**；但 kernel 二进制相同这点不受影响。
- 成功路径不保存窗口 trace，无法直接比较“成功窗口 gap 峰值”；2× 变慢只是间接证据（§8 残余）。

## 4. 根因

### 4.1 机制（高置信度）

1. `KERNEL_COORDINATION_LIMIT_NS = 2 ms` 的 `kernel_coordination_spent` 同时承载**连续 EL1 gap** 与 **EL1 Coordination class grant（console turn）的实际 debit**（[role_budget_v0199.rs:913-916](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/crates/kernel-core/src/control_plane/role_budget_v0199.rs#L913-L916>) + `settle` 的 `kernel_total` 分支）。两者都在 `account_coordination_gap`/`settle` 中检查是否超限。
2. L06 的修复（1dfbd3d5）把 console 的准入 quota 改为 `min(1 ms, 2 ms − 本窗 kc − 1.5 ms)`，即**固定假设未来的连续 gap 最多 1.5 ms**。这在此前的样本（commit message 引用的 1.22–1.65 ms）成立。
3. 本次 run 的 business/settlement 阶段（window 206 起）gap 需求为 **1.68–1.91 ms**：window 206 = 1,847,991（+跨界 61,258 → early check 1,909,249），window 207 = 1,680,970。**1.68 ms > 1.5 ms 的固定 headroom**。
4. window 207 在 kc=108,629 时按公式批准 quota 391,371 的 console grant，其实际 debit 323,151（在 quota 内；比 `quota − quota/4 = 293,529` 的 checkpoint 上界多 29,622，属文档化的 indivisible UART/settlement tail）。此后剩余 gap 需求 1,572,341，kc 从 431,780 累增到 **2,004,121**，被最后 5,517 ns gap 越线，触发 `Fault::Coordination` → `V020_SIGNED_RESIDENT_COORD_OVERRUN a=5517 b=20784661616 c=0` → `fence()` → `SECURE_DEGRADED`。

**根因一句话**：L06 的 console gap headroom 是**固定 3/4 包络**（1.5 ms），而本次 run 的 EL1 gap 需求（1.68/1.91 ms）超过了它；console 的实际 323,151 ns 与 gap 1,680,970 ns 合计 2,004,121 > 2 ms。**这是 L06 修复的残余/标定不足，不是旧固定 1 ms quota 规则的重现**（本次 quota 确实是 391,371，不是 1,000,000）。

### 4.2 触发条件与贡献因素

- **触发条件**：business/settlement-pending 阶段（`V020_SIGNED_BUSINESS_READY` 之后，约 20.6 s 起）：每窗 `settle_pending_business` 产生约 17 个 100 µs-quota Recovery grant 与大量 `sample_gap`（window 207 有 56 个 gap 行），gap 需求上升到 1.68–1.91 ms；同窗又获准了 console turn。
- **贡献因素 1（标定）**：L06 的 `CONSOLE_GAP_HEADROOM_NS` 是固定常量，来自旧样本最大 ~1.65 ms 的观测；无自适应/高水位。window 206 无 console 也到 1,909,249，距 2 ms 仅 90,751 ns，说明该阶段本就几乎无余量。
- **贡献因素 2（测试盲区）**：L06 replay harness 的 guarded 回放在 [signed_console_retry_harness.rs.in:259](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/tests/host/signed_console_retry_harness.rs.in#L259>) 用 `let used = actual.min(quota - quota / 4);`，把实际 console debit 截到 checkpoint 上界（293,529）；真实 actual=323,151。该模型回放 window 207 只得 1,974,499（误判 PASS）；用 captured actual 得 2,004,121（overrun）。**这是确定性回归没能拦住本类窗口的原因。**
- **贡献因素 3（尾部）**：`ConsoleTurn::permitted` 的 `quota/4` margin 不保证最后一步；一个不可分割的 UART/settlement tail 使 actual 可超过 checkpoint 允许值（本次 +29,622 ns），接近 reservation 上界。因此做准入预算时应把 console 的最坏 debit 视为 quota 上界，而非 checkpoint 上界。

### 4.3 置信度

- 机制与数字：**高**（trace 的 `a`/`b`/`c` 与回放逐位吻合；serial、run.json、summary.json 相互一致；helper 的 early/late 语义与源码一致）。
- “成功 run 是时序抖动（非代码差异）”：**高**（diff 只有格式化/digest；同 base；**签名 kernel ELF 逐字节相同**；3144 个 source input 仅 4 个 rustfmt/digest 文件不同；失败 run 的 media I/O 2.3×、总时长 2× 更慢）。但**具体是 CPU 调度抖动还是 QEMU 重建/runner I/O 变慢触发**，只有观测相关性，未能隔离（见 §8）。

## 5. 已排除假设

| 假设 | 探针/证据 | 结论 |
|---|---|---|
| 超时（`timeout_seconds=60`，guest 未在 60 s 内退休） | `run.json`: `qemu_exit=0`, `terminal_failure.marker=SECURE_DEGRADED`, `timeout_seconds=60.0`; 故障在 20.78 s；serial 有显式 `COORD_OVERRUN` + `SECURE_DEGRADED`；`summary.error=guest failed` 不是 `guest ...TIMEOUT` | **反驳** |
| 媒体 Recovery 不足（L06 的 2c7127db 目标） | serial `V020_SIGNED_MEDIA_BUDGET a=371 b=1150098870 c=8000000`、`V020_SIGNED_BUSINESS_READY a=1 b=14 c=0`（媒体阶段已完成）；trace `phase_end=1894`（`finish_media` 已写）；故障在 business 阶段（role grant / settlement grants）。且 L06 的 medium top-up 规则未超 Recovery 8 ms 类限（window 207 Recovery 242,516） | **反驳** |
| head 上新增代码/补丁导致回归 | `compare 11badb12...26031971...` 仅 7 文件的 rustfmt+digest；kernel 源语义相同 | **反驳**（但见 §9 的 ELF 比对） |
| L06 headroom 根本没有生效（还是旧 1 ms quota） | trace row2012 的 `quota=391,371` = `2,000,000−108,629−1,500,000`，与 `console_turn_quota` 完全吻合；不是 1,000,000 | **反驳** |
| 2 ms limit 被改大 / 未检查 | `KERNEL_COORDINATION_LIMIT_NS` 仍 `2_000_000`（[role_budget_v0199.rs:17](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/crates/kernel-core/src/control_plane/role_budget_v0199.rs#L17>)）；回放 last gap 得 2,004,121>2,000,000，与 a=5517 一致 | **反驳** |
| 角色/Recovery grant 把 kc 打满 | role grant actor 11（Supervisor, class Coordination, quota 500,000）与 17 个 Recovery grant 按 `settle` 都不增加 `kernel_coordination_spent`（只有 class Coordination + role_index None 才加，[:913-916](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/crates/kernel-core/src/control_plane/role_budget_v0199.rs#L913-L916>)） | **反驳**（kc 仅由 gap 108,629 + console 323,151 + 之后 gap 1,572,341 构成） |
| 60 s 之前 media zero-scan 过慢（旧 fork-vm 类） | media 阶段在 trace 前 1894 行已完成，`BUSINESS_READY` 之后还有约 2 s 的 role/console；故障 20.78 s | **反驳** |

## 6. 建议修复（给 L06；L13 未改产品）

优先级从高到低。**不**建议只调大 `CONSOLE_GAP_HEADROOM_NS` 常量到 ≥1.9 ms：那会让 `quota = 2ms − spent − headroom` 在 spent≥0 时恒 < `MIN_CONSOLE_TURN_NS=125,000`，等于永久 defer console。

### 6.1 主建议：把 gap headroom 改成“同 run 已观测 gap 高水位”，并把 console 最坏 debit 视为 quota 上界

1. 在 `Budget`/`Continuous` 上加一个已关闭窗口的 gap 高水位（例如 `gap_high_water_ns`，在窗口切换时用上一窗 `kernel_coordination_spent` 只含 gap 的值更新；或直接从 `continuous.trace` 的 gap 行累计）。注意 crossing gap 会被 `account_coordination_gap` 的 early check 记到旧窗，故高水位取“带 crossing 的旧窗 kc 最大值”更保守（本 run window 206：1,909,249）；取 in-window 1,847,991 也足够 defer。
2. `console_turn_quota`（[signed_resident.rs:3321-3336](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/kernel/src/arch/aarch64/production/signed_resident.rs#L3321-L3336>)）签名加 `gap_headroom: u64`，用 `let headroom = CONSOLE_GAP_HEADROOM_NS.max(gap_high_water_ns); let quota = CONSOLE_TURN_NS.min(available.saturating_sub(headroom));`，`quota < MIN_CONSOLE_TURN_NS` 仍走现有 `None → console_retry_after = next_boundary` defer 路径。
3. 更保守的准入判定：把 console 的**最坏 debit 视为 quota**（不是 `quota − quota/4`）：要求 `spent + quota + headroom ≤ KERNEL_COORDINATION_LIMIT_NS`。用本 run：spent=108,629，headroom=1,847,991 → `quota = 43,380 < 125,000` → **defer**；gap-only 1,680,970 ≤ 2,000,000，不越线。若 window 206 的 1,909,249 为高水位，同样 defer。
4. 风险评估：defer console 只会让 boot/roster/console 输出晚几窗（`console_retry_after` 已有的路径，pending 保留）；但 **defer 后是否仍能在 60 s 内完成 workload 需要原生重跑验证**（本报告未验证）。若发现长期 starvation，可对 `quota` 加下限/上限折中，或从源头降低 gap 需求。

### 6.2 次建议：修复 L06 replay harness 的乐观模型

- [signed_console_retry_harness.rs.in:259](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/tests/host/signed_console_retry_harness.rs.in#L259>)：`let used = actual.min(quota - quota / 4);` → 改为 `let used = actual.min(quota);`（captured actual 在 quota 内用实际；旧窗口 captured actual > 新 quota 时用 quota 上界）。这样 window 207 回放得 2,004,121 → 触发 overrun，old 6 个 FAIL_WINDOW 仍通过（L13 已用 Python 预演：FORK/PARALLEL/LINUX_PROCESS/EARLY_LINUX 的 guarded `min(actual,quota)` = 1,652,005/1,652,957/1,539,264/1,647,677；ARENA=1,448,233；JIT=1,591,058；全部 <2 ms）。worst-case `used=quota` 下也全部通过（1,583,654 / 1,765,102 等）。
- 把 `tests/host/f02_linux_trial_coord_window207.json` 的 57 个事件加进 `replay_window` 类测试，作为新的 captured 回归；并加“adaptive headroom defers → gap-only 通过”的反例。

### 6.3 备选/辅助（如果不想引入状态）

- **立即缓解（最小 hunk）**：把 console 的 `quota` 再 cap 到 `MIN_CONSOLE_TURN_NS`（125,000）而不是 `min(1 ms, available−1.5 ms)`；且只在 `spent` 很低、`next_boundary−now` 足够时准入。用本 run：spent 108,629 时 quota=125,000 → 即使最坏 actual≈125k，1,680,970+125,000=1,805,970 < 2 ms（余量 194,030）。但 window 206 类 1.91 ms gap 窗若获准 console 仍会越线（2.03 ms），所以只是缓解，不解决根因。
- **从源头降低 gap**：window 207 的 56 个 gap 中有 17 轮 `settle_pending_business`（`SETTLEMENT_CPU_NS=100_000`，[signed_resident.rs:2625-2660](</Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219/kernel/src/arch/aarch64/production/signed_resident.rs#L2625-L2660>)）；合并 settlement 轮次/减少 `sample_gap` 次数可降 gap 需求，但改动面比 6.1 大，且属 L04/L06 的预算语义，需单独 review。

### 6.4 不要做的

- 不要调大 `KERNEL_COORDINATION_LIMIT_NS` 2 ms 或 `CLASS_LIMITS`；不要重标/压制 `SECURE_DEGRADED`/`COORD_OVERRUN`（L06 原有约束）；不要只把 `timeout_seconds` 加大；不要在 `settle` 里把 console EL1 grant 从 `kernel_coordination_spent` 排除（那会放宽 2 ms 安全包络语义）。

## 7. 验证计划

| 层 | 命令 / 动作 | 通过判据 |
|---|---|---|
| host 确定性回放（已执行） | `git cyx-run python3 -B -m unittest tests.host.test_f02_linux_trial_coord_overrun -v` | 3 tests OK；4 个 Rust 断言全 ok（2,004,121 overrun；1,974,499 假通过；gap 1,680,970>1.5 ms；adaptive defer → 1,680,970 无 overrun） |
| host 既有 L06（已执行） | `git cyx-run python3 -B -m unittest tests.host.test_signed_console_retry -v` | 1 test OK（未破坏既有 harness） |
| L06 修复后的 host 回归 | 同上 + 把 harness `used` 改为 `min(actual,quota)` 后重跑 6 个旧 FAIL 窗口与新 window207 | 旧 6 个 `!overrun`；window207 `overrun`；adaptive headroom 下 window207 无 console 通过 |
| 原生重跑 | 新 head 的 PR 387 `Linux process native trial`（GitHub Actions，QEMU 10.2.2 构建） | 至少 2 次连续 PASS；serial 无 `COORD_OVERRUN`；`check_run` 的 `report==verified`、`qemu_exit==0`、workload contract 全满足；同时观察 window 206 类 1.9 ms gap 窗是否有 console 准入 |
| 反例回归 | 固定一份“gap=1.9 ms + console 0.3 ms”虚拟窗口（或本 fixture 加 window206 部分） | 新规则下必须 defer 或拒绝 console；旧固定 1.5 ms 规则必须复现 overrun（防回归） |

## 8. 未验证边界与残余

- **未做原生重跑**：不能证明 adaptive headroom 后 workload 仍在 60 s 内完成（defer 可能拖慢 console 输出/退休）。需要新 head 的原生 CI 重跑。
- **成功 run 的逐窗对照缺失**：成功路径不保存 CPU0 budget trace（`run.json` 无 `failure_budget_trace`，无 `cpu0-budget-trace.bin`），只能比较 ELF/source-inputs/媒体批次/诊断 finished_ns；无法直接对照成功窗口 gap 峰值。失败 run 的 2× 变慢（media batch 2.26×、finished_ns 10.43→20.78 s）与 QEMU binary 差异（同源不同 binary）只能作为相关性，**不能**区分是 CPU 调度抖动、runner I/O 变慢还是 QEMU 重建造成。
- trace 为 unsealed 失败诊断（`authoritative=false`），本报告不把它当成功 verifier；`failure_budget_trace` 的 header `count=0`，行数由连续非零行推断（2083），但 row0/row2082 与 serial 的独立锚点吻合。
- 未验证 `account_idle`/crossing 精确分割在本窗的其它路径（本窗无 crossing 除窗口首 gap；回放按 `account_coordination_gap` 标量路径处理）。
- 未证明“1.68 ms/1.91 ms gap 需求”的分布是随机的还是可复现的；只此 1 次失败 vs 1 次成功。需要多次成功/失败样本才能量化风险。
- 通过 compare API 而非本地 git object 验证 merge commit 关系（两个 CI merge commit 不在本地仓库；`git cat-file` 失败）。compare API 的 `files` 列表与本地 `git diff 141aa336..fcbf724f` 一致。

## 9. 对照数据与复算资产（成功 run / artifact）

- 成功 artifact：`linux-process-native-11badb12c98bd8cc080e8efa55b19c9af6bd3975-1`（id `17286720723`，42,684,797 B）→ `/Volumes/MacData/CyxiaOS/v0.30.3/tmp/l13-run50432094166/prev-complete.zip`（8 段 HTTP Range 并发下载后拼装，`unzip -t` OK）→ `prev/`。
- 失败 artifact：`linux-process-native-2603197185bb3b8bf281f8837e8ae815108fd5aa-1`（id `17287260647`，42,740,466 B）→ `art/`。
- 成功 `summary.json`：`status=PASS`，`source_commit=11badb12…`，`run_sha256=fc84b916b9af401ad7cc2d89441621545020c29fb5d0d569207e4a2196ecf16e`，signed ELF `1154a7f7…592d5`，qemu `558a7921…4556`，source_manifest `8a1709a0…7390`，source_tree `2fd17ec8…`。
- 失败 `summary.json`：`status=FAIL`，`source_commit=26031971…`，`run_sha256=358834506911207563229baaa411a083ad5fb0e104110899dacbfe933e03212c`，signed ELF `1154a7f7…592d5`（同），qemu `e0d6705a…32a1`，source_manifest `661dadef…33ba`，source_tree `36a978be…`。
- 成功 `run.json`：`status=PASS`，`transport={frames:55, lost:0, corrupt:0, pending_bytes:0}`，`serial_sha256=6d084e62…94c2`，`last_report={syscalls:27, faults:14, pending_resumes:49, exit_code:0, request_id:20}`，`diagnostic.finished_ns=10434667104`。
- 失败 `run.json`：`status=FAIL`，`transport={frames:49, lost:0, corrupt:0, pending_bytes:0}`，`serial_sha256=b2cdf277…1cbd`，`last_report={syscalls:18, faults:7, pending_resumes:35, exit_code:125, request_id:12}`，`diagnostic.finished_ns=20784481328`，`failure_budget_trace.sha256=7a85b373…7993`。
- `source-inputs.json` diff：两边各 3144 项，仅 4 项不同（`d02_owner_v0199.rs`、`ports/chromium/profile_binding_candidates.json`、`ports/chromium/sandbox_profiles.json`、`ports/chromium/upstream.lock.json`）；`kernel/` 0 项不同，3140 项相同。
- QEMU：`qemu-source.json` 除 `binary_sha256` 外完全一致（upstream `f8ed8165…`、两个 patch 哈希、changed source 各文件哈希一致）；`clang.json` lock 一致；QEMU binary `e0d6705a…32a1`（116,723,304 B）vs `558a7921…4556`（116,723,656 B）。
- 成功 run driver：`prev.clean.log:3344` 02:29:13.697 → `:3360` 02:30:02.224（48.53 s）`"status": "PASS"`；失败 run：`pr387_head2_linuxnew.log:3343` 02:35:41.974 → `:3359` 02:36:42.058（60.08 s）`"status": "FAIL"`。

## 10. 复算命令（reviewer 可直接跑）

```bash
# 提取 trace 的 window207 事件（只读）— 与 fixture 的 events 一一对应
cd /Volumes/MacData/CyxiaOS/v0.30.3/tmp/l13-run50432094166/art/trial/guest
python3 - <<'EOF'
import struct
raw=open('failure-cpu0-budget-trace.bin','rb').read()
H=struct.Struct('<22Q'); R=struct.Struct('<8Q'); W=100_000_000
h=H.unpack_from(raw); rows=[]
for i in range(4096):
    r=R.unpack_from(raw,176+i*64)
    if not any(r): break
    rows.append(r)
print('header', h[:9], 'rows', len(rows))
ev=[]; prev_wall, prev_tick = h[3], h[4]
for (end,tick,quota,deadline,scope,lower,aid,gen) in rows:
    actual=tick-prev_tick
    if max(prev_wall,end-1)//W==207:
        if scope==0: ev.append(actual)
        elif (scope&0xff)==4 and ((scope>>8)&0xff)==0: ev.append(-actual)
    prev_wall, prev_tick = end, tick
print(len(ev), ev)
EOF
# → 57 个事件，合计 1,680,970 gap + (-323,151) console。

# 确定性回放（L13 新增）
cd /Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-linux-trial-20261219
git cyx-run python3 -B -m unittest tests.host.test_f02_linux_trial_coord_overrun -v
```

## 11. 附：本 lane 改动（未提交则保持工作树）

- 新增 `docs/implementation/f02-l13-linux-trial-coord-overrun-20261219.md`（本报告）。
- 新增 `tests/host/test_f02_linux_trial_coord_overrun.py` 与 `tests/host/f02_linux_trial_coord_window207.json`。
- **未修改** `kernel/`、`crates/`、`tools/` 任何产品源码。
