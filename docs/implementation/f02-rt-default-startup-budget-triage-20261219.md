# F02 L11：RT rt-default 启动预算超支独立分诊（periodic-on 媒体 top-up；periodic-off/budget-off 证据饥饿）

日期：2026-12-19。分支 `work/v0303-f02-recovery-harness-20261219`，基线 `0ae29256`
（产品源码与 PR387 head `fcbf724f` 逐字节一致，见 §2）。只读诊断，未改任何产品源码；
新增本报告与确定性重放测试/夹具（`tests/host/test_rt_default_media_topup_replay.py`、
`tests/host/f02_rt_default_media_topup_20261219.json`）。

## 1. 结论摘要

1. **periodic-on 的失败是 L05/L06 的“同窗媒体 Recovery top-up”超支**，不是
   L06 自适应 pacing/console quota，也不是 L02 格式化/baseline flake。
   `V020_SIGNED_RESIDENT_OVERRUN a=0 b=3544361 c=3495664` 来自
   `try_reserve_media_recovery` 给出的“本窗剩余 Recovery”部分 grant：
   `quota = 8_000_000 − 4_504_336 = 3_495_664`，实际 CPU `3_544_361`，超出 48,697 ns。
   `next_operation` 的“跳过阈值” `quota − min(3.5ms, quota/2) = 1_747_832` 允许在
   某次 checkpoint 继续，随后一次 ~1.80 ms 的 checkpoint 间隔直接把结算推到
   `3_544_361 > 3_495_664`，在 `settle_observing` 的
   `receipt.actual_ns > grant.reserved_ns()` 处成为 `Fault::Budget`。
2. **192c8c70 的 RT default 是 PASS 的，且当时没有这个 top-up**（`try_reserve_media_recovery`
   由 `2c7127db`/`57a1c349` 引入；`192c → fcbf` 之间 `signed_resident.rs` 只有
   `be30a0c0` console quota 和 `2c7127db` media top-up 两个改动）。失败的 top-up
   是 211 个 partial top-up 中唯一超支的一个（其余 210 个实际 1.586–1.782 ms）。
3. **periodic-off / budget-off 是另一个问题**：没有 `OVERRUN` / `SECURE_DEGRADED`，
   串口只发出 `RT_ADMIT`、`RT_LIMIT`，**没有 `RT_ANCHOR`，也没有任何
   `RT_RELEASE`/`RT_COMPLETE`/`RT_STOP`**。验证器 `candidate()` 需要 `RT_STOP` 或
   ≥3 个 `RT_COMPLETE`，因此 90 s 超时报
   `fixed native run did not reach the registered outcome`。192c 的通过串口有
   `RT_ANCHOR`/`RT_RELEASE`/`RT_COMPLETE`；当前窗口进度帧间隔从 4 窗变为 8–9 窗，
   与 `be30a0c0` 的 console turn 配额收窄（~0.33–0.39 ms vs 1 ms）后的
   console/证据排水饥饿一致：`queue_realtime_trace` 只在 `EVIDENCE_WINDOWS=4` 的
   Roles-else 分支被调用，console 间隔超过 4 窗后该分支永远到不了。

## 2. 证据来源与源码身份

| 项 | 值 |
| --- | --- |
| 失败 run / job | `50432094200` / `155609308779`（rt-default，`failure`） |
| 工件 | `v0303-rt-default-2603197185bb3b8bf281f8837e8ae815108fd5aa-1`（id `17286323556`） |
| 工件 `source.txt` | head `2603197185bb3b8bf281f8837e8ae815108fd5aa`；tree `36a978beadf60f3d8ef937f21d9fde5f204de4f3` |
| 本分支 `fcbf724f^{tree}` | `36a978beadf60f3d8ef937f21d9fde5f204de4f3`（相同） |
| 工件 `source.json` | 3143 个源文件 sha256 与当前工作树逐一比对：**3143/3143 相同**（0 差异） |
| 通过基线 | run `49987764903` / job `154085867306`（rt-default `success`，2026-12-17）head `192c8c70`，tree `4245a77b…`，工件 `17086203325` |
| CI 日志 | rt-default：`Ran 63 tests in 29.306s` / `OK`（clean 日志 6596/6598），随后 6621 才是 `Process completed with exit code 1` |

> 说明：RT trial 用 `pull_request` 的 merge commit 检出（`GITHUB_SHA=260319…`），但其
> tree 与 `fcbf724f` 相同；`0ae29256` 只改 `tests/host/test_process_vm_owner.py`，
> 不影响产品源码。因此本文行号对 `fcbf724f`/`0ae29256` 产品文件一致。

## 3. periodic-on：精确解码

`V020_SIGNED_CPU_BUDGET_TRACE` 头 20×u64（160 B），其后每行 8×u64：
`[end_wall, end_cpu_tick, quota(reserved_ns), deadline, scope, end_before, id, generation]`。
`actual_ns = end_cpu_tick − 上一行 end_cpu_tick`（即 `Sample::settle` 的
`end.cpu_since(start.cpu_tick)`）。scope 低 8 位为 class+1（5=Recovery），

失败窗口（window 215）最后 3 行：

| row | end_wall | end_cpu_tick | quota | deadline | 说明 |
| --- | ---: | ---: | ---: | ---: | --- |
| 2135 | 21,509,666,592 | 1,351,305,192* | 8,000,000 | 21,550,229,312 | 满额 Recovery grant，actual **4,504,336** |
| 2136 | 21,509,678,576 | 1,351,315,008 | 0 | 0 | `try_reserve_media_recovery` 内 `sample_gap`；也是 top-up 的 start |
| 2137 | 21,515,962,544 | 1,354,859,369 | **3,495,664** | 21,559,678,576 | 部分 top-up；actual **3,544,361**，overrun **48,697** |

\* row 2135 的 start tick 为上一行（row 2134）的 `1,346,800,856`；行内为 end tick。
具体算式（均可由夹具重放）：

- `quota = 8_000_000 − 4_504_336 = 3_495_664`，与 `try_reserve_media_recovery` 的
  `remaining = RECOVERY_NS.saturating_sub(ledger.spent(Class::Recovery))`
  （`signed_resident.rs:1316`）一致；reservation 的 `deadline = start.wall + MAX_WALL_NS(50ms)`
  = `21,509,678,576 + 50,000,000 = 21,559,678,576`。
- row 2137 的 actual = `1,354,859,369 − 1,351,315,008 = 3_544_361`，**等于串口 b**；
  串口 c `3_495_664` 就是 quota；`b − c = 48_697`。
- `Budget::settle_observing`：`if receipt.actual_ns > grant.reserved_ns()`
  （`signed_resident.rs:1370-1376`）→ `Fault::Budget{actor:0, used:3_544_361,
  prepaid:3_495_664}` → `fence` 输出
  `V020_SIGNED_RESIDENT_OVERRUN a=0 b=3544361 c=3495664`
  （`signed_resident.rs:4214-4219`）→ `signed_roles_fenced`。
- 失败窗口前 210 个 partial top-up：actual 1.586–1.782 ms、quota 3.158–3.496 ms，
  过阈值后的结算迟到只有 2.8–33.9 µs（中位 6.6 µs）——checkpoint 通常很密。
  唯一失败的 row 2137 的 `actual − threshold = 1_796_529 ns`，即“跨过阈值后还有
  至少 1.796 ms 的 checkpoint 间隔”。每窗 full grant 为 216 个，partial 为 211 个。

`next_operation`（`signed_resident.rs:1581-1593`）对 partial top-up 使用
`margin = min(3_500_000, grant.reserved_ns()/2) = 1_747_832`，因此
`can_continue = elapsed < quota − margin = 1_747_832`。在阈值以下（哪怕只差 1 ns）
仍会继续执行下一个媒体操作；而该操作到下次 checkpoint 的耗时没有上界（本次
≥1.796 ms），所以 `elapsed` 从 <1.748 ms 直接跳到 3.544 ms，超过整个 quota。
满额 8 ms grant 的阈值是 `8ms − 3.5ms = 4.5ms`，同一次 3.54 ms 实际可以吸收；
**超支只在 partial top-up 上发生**。

### 3.1 归因（哪一 lane / 哪个改动）

`git diff 192c8c70..fcbf724f -- kernel/src/arch/aarch64/production/signed_resident.rs`
只有两处：

- `be30a0c0` “fix(F02): reserve CPU0 coordination headroom for console turns”
  —— console quota（本报告 §4 的独立问题相关）。
- `2c7127db` “fix(F02): reclaim unspent media Recovery credit in the same window”
  —— 新增 `try_reserve_media_recovery`（:1306）、top-up 调用（:1609-1623）、
  `media_partial` 阈值缩小（:1581-1590）。**这是 periodic-on 超支的直接来源**
  （L05/L06 媒体 top-up；同补丁在另一分支为 `57a1c349`）。

192c8c70 树没有 `try_reserve_media_recovery`，且其实测 rt-default 为 success：
periodic-on 5 个 `RT_COMPLETE`、periodic-off 4 个、budget-off 1 个 `RT_STOP`。
`bb7cb1e5`（L02 rustfmt）、`0ae29256`（仅测试）、`4e832262` D02 profile 都与该路径
无关。

## 4. periodic-off / budget-off：未达 registered outcome（独立失败）

两个用例串口均**没有** `V020_SIGNED_RESIDENT_OVERRUN`、`V020_STARTUP
SECURE_DEGRADED` 或其他 fault 标记；`RT_*` 只有：

```
RT_ADMIT a=2 b=258 c=500000000
RT_LIMIT a=2 b=30000000 c=400000000
```

无 `RT_ANCHOR` / `RT_RELEASE` / `RT_COMPLETE` / `RT_STOP`。而 192c 的通过串口有
`RT_ANCHOR`、`RT_RELEASE`、`RT_SETTLE`、`RT_COMPLETE`（periodic-off 4 个）或
`RT_STOP`（budget-off 1 个）。因为 `candidate()`
（`tools/verify_v0303_realtime_default.py:166-192`）要求出现 `RT_STOP`，或
`RT_COMPLETE ≥ 3` 且 `RT_RELEASE` 数相等、progress ≥ 3，所以循环 90 s 后抛出
`fixed native run did not reach the registered outcome`（:953）。串口尾部：
periodic-off 末行 `BUSINESS_PROGRESS a=706 b=462 c=709`（progress 73 条）；
budget-off 停在 `a=12436 b=26 c=12420`（progress 64 条）。

**与 console/证据排水的关系（强时间相关，尚需一次 rerun 或 QEMU 复跑确认）**：
`queue_activity`（`signed_resident.rs:3860`）的循环是
Roles(if `window >= proof_window`) → Budget → Business → Roles；只有
`Roles` 的 else 分支（:3872，条件不满足 `window >= proof_window`）才调用
`queue_recovery_report` 与 `signed_business::queue_realtime_trace`（:3906）。
`proof_window = window + EVIDENCE_WINDOWS(4)`（:160、:3353、:3874）。
- 192c：progress 窗口 195→199→203（Δ=4，匹配 `EVIDENCE_WINDOWS`），console 每次
  grant 1 ms（`CONSOLE_TURN_NS`），因此每个 Roles 周期都能落到 else 分支排空
  RT trace，`RT_ANCHOR` 等能全部输出。
- 当前：progress 窗口 257→266→274→283→292…（Δ≈8–9）；`be30a0c0` 把 console grant
  配额改为 `console_turn_quota`（:3321-3335）：`min(1ms, available − 1.5ms)`，实测
  多数 0.33–0.39 ms（空窗上限 0.5 ms），并且 `<125 µs` 时直接 defer。console turn
  变稀后，每次到达 Roles 时 `window` 已 ≥ `proof_window`，只走 progress 分支，
  trace 永远排不出去：当前串口在 `RT_LIMIT` 之后只剩
  `RESIDENT_PROGRESS`/`RESIDENT_CPU`/`BUSINESS_PROGRESS` 三种帧。`RT_ADMIT`/`RT_LIMIT`
  是首个 Roles 之前/首个 else 分支仅有的 2 个成功排水。注意两种 off 用例都如此，
  与 control plane 是否开启无关；periodic-on 则在更早的媒体阶段就超支，没到 RT。

建议 L06 在修 top-up 后执行一次 RT rerun 验证：如果 periodic-off/budget-off 仍无
`RT_ANCHOR`，则需二选一：(a) 放宽/调整 console quota 使 console 间隔 ≤
`EVIDENCE_WINDOWS`；(b) 把 `queue_realtime_trace` 从 `EvidenceFrame::Roles` else
分支移出（任意 console turn 都可尝试排空 pending trace，例如在
`queue_activity` 开头或每个分支都调一次）。这不是“RT 任务没跑”的结论——串口
只证明**证据没被排水**，不能证明 guest 内 RT 未运行。

## 5. 最小修复建议（给 L06/L05）

1. **A（最稳，恢复 192c 行为）**：让 `try_reserve_media_recovery` 不适用于 RT
   default（`cyxia_business_realtime`）或所有非 dynamic startup profile。
   满额 8 ms 的 `reserve_recovery` 已能吸收本次 3.54 ms；top-up 收益仅 ~2 ms 媒体
   延迟。风险最低，不改变任何不变量/阈值。
2. **B（保留 top-up 的通用修复）**：把“能否继续”的阈值与**实测最大 checkpoint
   间隔**绑定，而不是固定 `quota/2`：只有 `quota − threshold ≥ 最坏间隔`（本次至少
   1.796 ms，建议留 2 ms）才允许 continue；例如
   `threshold = min(1_000_000, quota.saturating_sub(2_000_000))`，若阈值 ≤0 就放弃
   top-up（等下一窗满额 grant），并保留 `MIN_MEDIA_TOPUP_NS`/2 ms 协调/8 ms 配额
   约束。由于剩余额度可低至 3.158 ms（`MIN_MEDIA_TOPUP_NS=2ms`），只把阈值降到
   1 ms 而不检查 `quota−threshold` 在更小余量下仍可能超支。
3. **不要**把 top-up 阈值降到 0 或“靠运气”；也不要用放宽 `Fault::Budget` 判定/
   放宽 verifier 阈值来“修复”。本次 `Fault::Budget` 检测正确（48,697 ns 超支）。

## 6. 确定性重放

`tests/host/test_rt_default_media_topup_replay.py` + 夹具
`tests/host/f02_rt_default_media_topup_20261219.json`：夹具保存 periodic-on
全部 216 个 full Recovery grant 与 211 个 partial top-up 的 trace 字段与 actual，
无需 QEMU/产品改动即可重放：

- 211 个 partial 中恰好 1 个超支（row 2137，quota 3,495,664 / actual 3,544,361 /
  overshoot 48,697，与串口 b/c 一致）；
- `quota == 8_000_000 − 4_504_336`；`deadline == start.wall + 50_000_000`；
  actual == tick 差；
- 当前阈值 `1_747_832` 下“阈值下一点 → 下一个 checkpoint 3_544_361”会超支；
- 其余 210 个 actual 为 1.586–1.782 ms、越过阈值后的 settle 迟到 2.8–33.9 µs；
- 若采用 §5.1 的 1 ms 阈值，对全部 211 个 quota 余量均 > 观测到的 1.796 ms gap；
  若采用 §5.2 的 guard，则 `quota − threshold ≥ 2 ms` 对全部成立。

运行：`git cyx-run python3 -B -m unittest tests.host.test_rt_default_media_topup_replay -v`
→ 7 tests OK。

## 7. 复现命令与工件读取

- 日志：`gh run view --job 155609308779 --log`（rt-default；clean 行号见 §2）。
- 工件：`gh api repos/cyllor/CyxiaOS/actions/artifacts/17286323556/zip`（47,578,646 B；
  `artifacts/realtime-default-host/native-run.json`、`_temp/rt-default-evidence/
  {periodic-on,periodic-off,budget-off}/capture/{serial.txt,V020_SIGNED_CPU_BUDGET_TRACE.bin,run.json}`）。
- 基线：`gh run view 49987764903 --json jobs` → job 154085867306 rt-default success；
  工件 `17086203325`。
- 解码要点见 §3；夹具由同一 `struct.unpack("<…Q")` 解码得到（20×u64 头 + 8×u64 行）。

## 8. 残余 / 未证实

- periodic-off/budget-off 的“console 配额 → trace 饥饿”是强时间相关假说；未在本地
  QEMU 复跑验证，需 L06 rerun 确认（若仍无 `RT_ANCHOR`，应优先试 §4(b) 的
  trace 排水位置修改）。
- checkpoint 间隔没有理论/工程上界，任何“阈值”启发式都只能降低而不能证明消除
  partial top-up 超支；§5.1 的 profile 级关闭是唯一不依赖时间上界的方案。
- 本文未修改产品源码；实现由 L06 在其 lane 完成，之后需 RT trial 的
  periodic-on/off、budget-off 三条用例重跑通过作为关闭证据。
