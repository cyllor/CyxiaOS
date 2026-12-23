# F02 `rt-default` 诊断修复：代码/合同映射、owner 决策与验证红线（DF09）

- 日期：2026-12-19
- 工作树：`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-df09-contract-notes`
- 分支：`work/v0303-f02-df09-contract-notes`
- 基线：`a4f7d2b33e00ac3e6e343edfcd0f656639f75eaa`（tree `df90a5194d42e29bf7f731b8eb38a301611ebc94`）
- 诊断输入：`/Users/robin/Documents/deepseek-harness/default-workspace/CyxiaOS_问题诊断_20261219T051006229Z.md`（D01–D10 只读诊断汇总；sha256 `b1c48aed2b46f38f2b217f20fe93c0f1dd2c9cb8291c9bb5f598ccb32b466a09`），下称“诊断报告”。诊断对象为 `a4f7d2b3` 上 run `50442654053` 的 `rt-default`（attempt 1–4 FAIL、attempt 5 PASS，最终 run success）。
- 性质：**只读契约/代码映射与变更边界说明**；不是修复实现、不是新的运行证据，不提升任何正式门。本分支只新增本文件，不改设计、manifest、源码、测试、工作流，不 push。
- 行号口径：全部 `file:line` 按 `a4f7d2b3` 工作树（DF01–DF08 修复尚未合入本工作树）；设计册按本工作树 `docs/design/v0.30.3/`（F02、03、04、F13、F15 与系统盘主 checkout 逐字节一致）。修复集成后应按**符号名/函数名**重新锚定行号，不能把行号当身份。
- 相关合同入口：`docs/design/v0.30.3/分册/F02_CPU调度与进程管理.md:147-176`、`docs/design/v0.30.3/分册/F15_验证验收与工程交付.md:98,580-591,792`、`docs/design/v0.30.3/03_需求与验收追溯矩阵.md:234,1646-1650`、`docs/design/v0.30.3/04_实施阶段与开放事项.md:42,172-173`、`docs/design/v0.30.3/分册/F13_统一安全底座与审计.md:557`、`docs/design/v0.30.3/02_架构决策与接口契约.md:510-516`、`docs/design/v0.30.3/manifest.json:2-15`。
- 缩写约定：`verify`=`tools/verify_v0303_realtime_default.py`；`fixture`=`tools/v0303_linux_process_fixture.py`；`F02`/`F13`/`F14`/`F15`=`docs/design/v0.30.3/分册/Fxx_*.md`；`02`/`03`/`04`=`docs/design/v0.30.3/0N_*.md`。裸文件名按模块消歧：`signed_resident.rs`=`kernel/src/arch/aarch64/production/signed_resident.rs`，`signed_business.rs`=`kernel/src/arch/aarch64/production/signed_business.rs`，`realtime.rs`=`.../signed_business/realtime.rs`，`observation.rs`=`.../signed_business/realtime/observation.rs`，`resident.rs`=`.../production/resident.rs`，`console.rs`=默认指 `kernel/src/arch/aarch64/console.rs`（内核核心库版本会写全路径），`smp.rs`=`kernel/src/arch/aarch64/smp.rs`，`signed_control.rs`=`.../production/signed_control.rs`，`role_budget_v0199.rs`=`crates/kernel-core/src/control_plane/role_budget_v0199.rs`，`role_manifest_v0199.rs`=`.../role_manifest_v0199.rs`，`scheduler.rs`=`crates/prototype/src/domains/tasks/scheduler.rs`。

## 1. 结论与分类总览

诊断报告的主结论是：`rt-default` 的间歇失败**不是单一确定性源码缺陷**；可证实的确定事实是同一 kernel ELF、同一 QEMU binary 的 a4 attempt 4 全 FAIL、attempt 5 全 PASS。主因是宿主/TCG 时序抖动触发两处余量过紧的固定边界（启动期 500 µs Decision 额度、每 CPU 128 条 RT trace 环）和 verifier 的采集停止边界；其中另含**确定的 verifier 假阳性**与**真实 guest 缺陷**。

| ID | 诊断报告条目 | 判定 | 承接 lane | 摘要 |
| --- | --- | --- | --- | --- |
| B1 | P0 #1–2（§6） | **bug fix（verifier）** | DF01 | `verify_probe` 把 RT 非完成断言套到 GENERAL slot 1/3。 |
| B2 | P1 #3–4（§6） | **bug fix（verifier/capture 边界）** | DF02 | `periodic_capture_ready` 瞬时 `completed==releases` 硬门、`freeze_complete_capture` 反复 stop/cont、ready progress 未限定 anchor 之后。 |
| B3 | P1 #6（§6） | **bug fix（guest UART 原子性）** | DF03 | fault `report()` 直写与未排空 `OutputQueue`/共享 `LOG_SEQUENCE` 交织，产生 seq91/92/93 corrupt UART。 |
| B4 | P1 #7 排水部分（§6） | **bug fix（guest 排水，固定容量内）** | DF04 | `queue_realtime_trace` 只在 Roles-else 且 `pending==0` 时每 turn 最多 1 条；慢 cadence 下 128 环溢出。 |
| O1 | P1 #8（§6；§3.3、§3.5.1） | **owner decision** | DF05 → lead | 启动期 500 µs Decision 全预付 turn 超支；是否拆 turn/加 headroom/保持现状。 |
| O2 | P1 #7 容量部分（§6） | **owner decision** | DF04 → lead | `RECORDS=128` / `52,432 B` 预算是否调整、如何重算元数据账。 |
| O3 | P1 #5（§6）与 90 s | **owner decision** | lead / verifier owner | 90 s timeout、`runs_per_case=1`、是否新增环境慢分类/重试协议。 |
| O4 | `F02:149`、RT-T36 | **owner decision（默认红线）** | lead / 设计所有者 | trace loss 规则；“丢失观测=验证失败”不得静默放宽。 |
| E1 | P2 #10（§6） | 环境/身份加固（非阈值修复） | DF06 | QEMU 构建非确定性、宿主速度遥测；不改判定/阈值/重试。 |
| U1 | P1 #9（§6；§3.5.2） | **未决诊断** | DF07 | a3 budget-off 的 90 s QMP timeout 根因未唯一确定，不得写成 RT 违约或已修复。 |
| U2 | §3.5.1 | 真实 guest 超支 + 证据 bug | B3 + O1 | a1 的 Supervisor `777,049 > 500,000` 是真实超支；B3 只修证据，不会让 a1 PASS。 |

**三个不可混淆的结论：**

> **2026-12-19 集成后状态修正（DF10/DF11）**：B3（DF03 `aafcfba7`）与 B4（DF04 `902c845c`）曾实现并推送至 head `9268d3ab`，但该 head 的 GitHub Actions 出现新的回归：`rt-default periodic-on` 的 `V020_SIGNED_RESIDENT_OVERRUN a=0 b=153014 c=147594`、Native owner `runtime-epoll` 的 `V020_SIGNED_RESIDENT_OVERRUN a=0 b=138497 c=130110`，以及 `dynamic-epoll` 的 dispatch `actual_ns=2864757 > reserved_ns=2750000`。这些失败指向在已预付 console turn 内追加排水/延后报告工作量而没有同步预留账，不能作为安全修复合入。因此已由 `09dd93fc`、`7735cab7` 回退 DF03/DF04 产品修改；**B3/B4 重新记为 OPEN，待重新设计（不得通过放宽预算或阈值解决）**。仍保留：DF01 verifier slot 作用域、DF02+DF11 capture 严格边界（raw 字节不裁剪、current is None）、DF06 构建身份/速度证据、DF05/DF07/DF09 证据与 owner 决策材料、DF08 冻结回放回归。本文件 §3 的 B3/B4 “bug fix” 仅记录当时的实现方案，不代表最终集成状态。

1. `budget-off` att4 的 `overrun workload unexpectedly completed` 是 **B1 的 verifier 假阳性**，不是内核 RT 违约：`check()` PASS、slot2（RT）`completed=0`，只有 GENERAL slot1/3 合法完成被误判（诊断 §3.5.3）。
2. `periodic-off` 的 `RT_TRACE_LOST` 是 guest 环**真的溢出**；verifier 从严拒绝符合合同（`F02:149`、`03:1646`）。`check()` 在首次完成边界的前缀上可 PASS，说明它不是“RT 调度义务已违约”的证据，而是停点/排水问题放大（诊断 §3.4）。
3. 即使修完 B1–B4，也不等于正式门通过：`RF-T02`/`RT-T36/37/38` 仍 `NOT_RUN`（`03:234,1646-1648`），attempt 5 的单次 PASS 只是 `a4f7d2b3` 上的一次 QEMU 集成观察，不是 RT-P2 统计闭合或 RT-P3 硬实时资格（`F02:176`、`02:510-516`）。

## 2. 契约基线与证据摘要

### 2.1 `rt-default` 的判定语义

| 场景 | 必须满足 | 设计/验收锚点 |
| --- | --- | --- |
| `periodic-on`（periodic + control ON） | ≥3 个完整周期作业；RT 授权/限额/锚点/释放/结算/完成链一致；普通任务持续前进；控制面 READY 并与业务 epoch 绑定 | `F02:147-152`、`F02:169`、`F15:580-591`、`03:1646-1648` |
| `periodic-off`（periodic + control OFF） | 同上，且不得出现 `V020_SIGNED_CONTROL_READY`；OFF 不要求控制角色活动 | 同上 |
| `budget-off`（overrun + control OFF） | RT 由预算耗尽或停止余量停止（`RT_STOP` 原因 1/7）；未用 tail + 实际扣账 = 30 ms；不得 `RT_COMPLETE`；停止后普通任务继续前进 | `F02:150-152`、`verify_v0303_realtime_default.py:204-313` |
| 证据完整性 | 原始 UART 与三个 EL0 栈读回可离线复算；**丢失观测会使验证失败**；不完整轨迹不得验收通过；不删失败、不改阈值 | `F02:149`、`F02:169`、`F02:191`、`03:1646-1647`、`F15:98` |
| 证据类别 | MODEL/HOST、QEMU-NATIVE、HARDWARE-TIMING、ANALYTIC-BOUND 分开记录；QEMU 只描述本次模拟运行 | `02:510-516`、`F02:176` |

验证器固定值（`tools/verify_v0303_realtime_default.py:38-52`）：`PERIOD_NS=500ms`、`DEADLINE_NS=400ms`、`BUDGET_NS=30ms`、`EXIT_MARGIN_NS=100µs`、`NATIVE_TURN_NS=4ms`、`MINIMUM_JOBS=3`、`PERIODIC_PROGRESS_SAMPLES=3`、`TIMEOUT_SECONDS=90`、`TERMS={"periodic":1_000_000,"budget":1<<32}`。这些是判定用的冻结合同数值，**不是可在修复中顺手调整的参数**。

资源/预算基线：

- 调度器固定存储上限 `52,432 B`，启用实时目录时额外计入**每 CPU 128 条**有界观测队列；丢失观测会使验证失败（`F02:149`）。
- 2 ms 执行片 + 2 ms 停止余量；任何测得超支完整保留（`F02:150`）；每 100 ms 最多 90 ms 的承诺上限继续生效（`F02:148`）。
- `ResourceSchema.v1 / resource.decision_slot_us` 的 `REF-A53-QEMU-4` 参考实例值为 500 µs（`F13:557`）；启动阶段 `minimum_decision_grant` 等完整 Decision 额度再开始（`F02:154`）。
- 阈值纪律：运行前冻结；事后放宽须新修订并重跑，保留原失败（`F15:98`、`F15:792`）；`RT-T37` 明确“不删失败或改阈值”（`03:1647`）。

### 2.2 诊断证据摘要（仅重述映射所需事实）

- **身份**：b555 与 a4 的三份 kernel ELF 分别逐字节相同（`c4c4bdd8…`/`d77ca469…`/`7afd1a37…`）；a4 artifact `source.json` 的 3147/3147 源 SHA 与 `a4f7d2b3` 工作树一致；b555→a4 的 13 个改动中只有 2 个 kernel 源文件，且在 rt-default 的 feature/cfg 下不编译（诊断 §3.2、§3.7）。`b555→a4` 的 QEMU binary 不同，但 a4 attempt 4 与 5 复用同一 `db4f1673…`，结果却翻转（诊断 §3.1）。
- **宿主速度相关性**：63-test 套件快组 20.47–21.34 s → 11/12 case PASS；慢组 23.36–28.63 s → 0/9 PASS；`host phase r≈0.998`、`QEMU phase r≈0.935`（诊断 §3.6，统计相关，非因果隔离）。
- **periodic-on**：a4 att1 actor 2 `685,344 > 500,000`；att3 actor 8 `510,963 > 500,000`；att4 actor 2 `546,721 > 500,000`。均发生在 `await_deterministic_control` 启动路径、`RT_ADMIT` 之前；actor 2=DeterministicController、actor 8=Publisher（诊断 §3.3；`role_manifest_v0199.rs:84-125`；`signed_control.rs:466-473`：相位 1=Ingress、2=Resolve）。
- **periodic-off**：guest probe 显示完成 19–25 个周期作业，但 UART 只交付 0–4 个 `RT_COMPLETE`；`RT_TRACE_LOST a=2 b=2/42/3`（att1/3/4）；`RECORDS=128` 环满（诊断 §3.4）。a4 已含 `074e2f88` 的 `proof_window` 刷新，仍发生溢出。
- **budget-off att4**：`check()` PASS（`completed_jobs=0`、`StopReserve`、`26,391,345+3,608,655=30,000,000`）；slot2 `completed=0,progress=10,836,612`；slot1/3 `completed=2,total=9,223,372,039,002,259,456,wake=50,549,769,504/50,535,987,168,progress=68,891,462/74,340,505`（诊断 §3.5.3）。
- **budget-off att1**：actor 11（Supervisor）`777,049 > 500,000` 真实超支；seq91（`V020_SIGNED_RESIDENT_CPU`，90 B）被截断，中间插入完整 seq92（`V020_SIGNED_TURN_PHASE_NS a=11 b=0 c=0`）再接回 seq91 剩余；transport `frames=91,lost=1,corrupt=90,pending=64`；不是 1 MiB ringbuf 溢出（约 6.8 KB）（诊断 §3.5.1）。
- **budget-off att3**：90 s deadline 到期时仅交付 `RT_ADMIT`，UART valid（`lost=0,corrupt=0,pending=70`），QMP 无未回复请求；普通 progress window 372→889，RT 任务进度冻结（诊断 §3.5.2）。
- **QEMU**：source/patch 摘要三份一致，binary SHA 不同（`6a04096f…`/`8d168e11…`/`db4f1673…`），差异在 decodetree 生成布局/pack 编码；PMU/CNTPCT 计时函数三份二进制字节级一致（诊断 §3.7）。

## 3. bug fix 项（B1–B4）

> 这四项是**确定的代码缺陷**；修复必须限制在各自 lane 的允许文件内，且不得改变第 2、5 节的合同判据与红线。行号按 `a4f7d2b3`。

### B1（P0 #1–2）`verify_probe` slot 作用域 — bug fix，DF01

**诊断与证据.** `verify_probe(raw, case, minimum_completed)` 对 `case=="budget"` 一律要求 `completed == total == wake == 0`（`tools/verify_v0303_realtime_default.py:316-329`，尤其 `:325-327`），但 `capture()`/`replay()` 把同一个 `case` 套给三个 probe（`:945-947`、`:997-998`）；只有 selector 2 是 RT（RT 清单在 `:542-544`；`probe_locations` 返回 slot 1/2/3 的物理位置，`:624-656`）。slot 1/3 是 GENERAL。a4 att4 budget-off 的 `check()` 与 slot2 都通过，只有 slot1/3 以 `overrun workload unexpectedly completed` 抛错（诊断 §3.5.3）。

**代码锚点.**
- `verify_probe`：`tools/verify_v0303_realtime_default.py:316-329`（`periodic` 分支 `:322-324`、`budget` 分支 `:325-327`）。
- 调用缺 slot 作用域：capture `:945-947`；replay `:997-998`。
- 只有 selector 2 是 RT：`:542-544`；probe 槽位映射 `:624-656`（slot 1/2/3）。
- `check()` 本来就要求停止后 GENERAL 继续前进：`:302-307`。
- 常量：`PROBE_MAGIC`/`PROBE_BYTES`/`TERMS` `:49-52`。

**合同锚点.** `F15:580-591`（RF-T02 实时默认普通入口，普通授权接口 + 真实 RT 资格/预算/停止，不是专用测试函数直接调用）；`03:1646`（RT-T36：不完整轨迹不得验收通过）；`03:1647`（RT-T37：不删失败或改阈值）；`F02:149`（丢失观测）；`F02:150`（测得超支保留）；`F15:98`（阈值纪律）。

**为什么是 bug fix、不是放宽.** RT 的零完成断言本来就只适用于 RT slot2（`completed==total==wake==0` 且 `progress<terms`）；GENERAL 任务合法完成普通循环后被套用 RT 规则，属于作用域错误。修复只需把作用域参数化，并且同时为 GENERAL 补上身份/算术/进度结构校验，覆盖不下降。**不得**借机改 `check()`、`TIMEOUT_SECONDS`、`PERIOD_NS` 等阈值，也不得删 `RT_TRACE_LOST` 门。

**验证判据.**
1. a4 att4 budget-off 的 D4 数值：slot1/3 PASS（`completed=2,total=9223372039002259456,wake=50549769504/50535987168,progress=68891462/74340505`）、slot2 PASS（`completed=0,progress=10836612`）；整份 replay `a4 att4 budget-off` 退出 0/PASS。
2. 负例仍 FAIL：RT slot2 `completed>0`；GENERAL 的 `magic`/`terms`/`reserved` 错或 `progress` 非法或 `total != terms*(terms+1)//2`。**注意 `total` 是单次 inner sum `T(T+1)/2`，不是 `completed * T(T+1)/2`**（D4 实测：`terms=2^32`、`total=9,223,372,039,002,259,456`，与 `completed=2` 无关）。
3. `check()` 的 `completed_jobs=0`、`StopReserve` 精确 30,000,000、停止后 GENERAL 进度条件不得放松。
4. `tests.host.test_v0303_realtime_default` 原有用例全过；新增回归覆盖 capture/replay 两处作用域一致（命令见 §6.2）。

### B2（P1 #3–4）capture 停止边界与 ready 条件 — bug fix，DF02

**诊断与证据.** `periodic_capture_ready` 要求 `completed>=3 and completed==sum(RT_RELEASE) and progress>=3`（`tools/verify_v0303_realtime_default.py:184-191`）；`periodic_stopped_boundary` 在 ready 后再查，若新 `RT_RELEASE` 出现就 `cont`（`:194-201`）；`freeze_complete_capture` 在 `decoder.buffer` 非空时反复 stop/cont（`tools/v0303_linux_process_fixture.py:957-983`）。a4 att2 periodic-on 首次在 3 complete 达标后，因第 4 个 release 又 75 stop/73 cont，最终 `RT_TRACE_LOST b=2`；a4 att4 periodic-off 类似（20 stop/18 cont、3 次 loss）（诊断 §3.4）。**对首次 3-complete 边界或最后 complete 的原始前缀，`check()` 均可 PASS**（D03/D09）。`D09` 还指出 ready 的 progress 计数未限定在 `RT_ANCHOR` 之后，boot progress 可能凑数。

**代码锚点.** `tools/verify_v0303_realtime_default.py:184-201`（ready/stopped boundary）、`:911-918`（`candidate`）、`:924`（deadline 只算一次）、`:930-949`（candidate→freeze→最终 stop→check）；`tools/v0303_linux_process_fixture.py:957-983`（`freeze_complete_capture`）。共享函数还被 `tools/v0303_linux_process_fixture.py:1327`（Linux process 捕获）与 `tests/host/test_linux_process_fixture.py:225` 使用。

**合同锚点.** `F02:149`（丢失观测使验证失败）、`F02:169`（每场景一次冷启动、保留失败记录）、`F02:191`（从原始帧复算、保留损坏记录）、`03:1646`（RT-T36）；`F15:98`（阈值纪律）、`F15:580-591`（RF-T02）。

**修复边界.**
- 只修 verifier/采集边界：用**完整帧的停止视图**判定；ready/停止条件不能把瞬时 `completed==releases` 当不可失败的硬门，也不能因新 release 无限 `cont` 追逐；progress 只计 `RT_ANCHOR` 之后。
- 任何 `check()` 断言（`RT_RELEASE` 连续、deadline、CPU 对账、`current is None`、`completed>=3`）不得降低；`RT_TRACE_LOST` 仍 FAIL；deadline 不得续期；单次冷启动不得变重试。
- 若改动共享 `freeze_complete_capture`，必须回归它的 Linux process 调用者。
- DF02 按 task-29 先向 lead 报告方案；在 lead 通知 DF01 已集成前不得并发编辑 `tools/verify_v0303_realtime_default.py` 与 `tests/host/test_v0303_realtime_default.py`。

**验证判据.**
1. 合成：到达完整 COMPLETE 的冻结前缀 PASS；含未关闭 RELEASE 或缺 COMPLETE 的前缀仍 FAIL；`check()` 的 `current is None` 与 `completed>=3` 保留。
2. a4 att2 periodic-on 与 att4 periodic-off 的**冻结前缀**回放 PASS 且无 `RT_TRACE_LOST`；不得靠截断未关闭 release 或丢弃未读字节得到 PASS。
3. 新增负例：只有 `RT_ANCHOR` 之前的 progress 不满足 `PERIODIC_PROGRESS_SAMPLES`；不得用 boot progress 充当 post-anchor 证据。
4. deadline 从进程启动只算一次（`:924`），stop/cont 不续期；超时仍 FAIL。
5. `tests.host.test_v0303_realtime_default`、`tests.host.test_linux_process_fixture` 相关用例全过；原生 rerun 无 loss。

### B3（P1 #6）UART 帧原子发布 — bug fix，DF03

**诊断与证据.** a4 att1 budget-off：seq91（`V020_SIGNED_RESIDENT_CPU`，90 B）被截断为前缀，中间插入完整 seq92（`V020_SIGNED_TURN_PHASE_NS a=11 b=0 c=0`）后接回 seq91 剩余；transport `frames=91,lost=1,corrupt=90,pending=64`（byte offset 6617；诊断 §3.5.1）。原因：fault 路径 `report(...)` 直接写 UART（`signed_resident.rs:2396-2415` → `smp.rs:417-420` → `kernel/src/arch/aarch64/console.rs:6-55` 的 `log`/`try_log`），与 `OutputQueue<128>` 的半帧、共享 `LOG_SEQUENCE` 冲突；`kernel/src/arch/aarch64/console.rs:140-160` 已明确“no direct/emergency writer may interleave an admitted partial frame”。这不是 1 MiB ringbuf 溢出（约 6.8 KB）。`corrupt UART trace` 同时掩盖了真正的 Supervisor 超支（actor 11，quota 500,000、actual 777,049）。

**代码锚点.**
- 核心帧写/队列：`crates/kernel-core/src/console.rs:6-30`（`write_frame`，64 B 分块）、`:34-90`（`OutputQueue` 原子入队/精确后缀 drain）。
- 内核直写路径：`kernel/src/arch/aarch64/console.rs:4-55`（`LOG_SEQUENCE`、`log`、`try_log`）、`:140-160`（`enqueue_resident_frame` 与不可交织声明）。
- fault 报告：`kernel/src/arch/aarch64/smp.rs:417-420`（`report`→`super::log`）；`kernel/src/arch/aarch64/production/signed_resident.rs:2396-2415`（`V020_SIGNED_TURN_PHASE_NS`/`SLOWEST_SVC_NS`/`V0301_SIGNED_SERVICE_PHASE`）。
- 控制台预算：`kernel/src/arch/aarch64/production/resident.rs:37`（`TX_BYTES_PER_TURN=64`）、`:141-164`（drain）。

**合同锚点.** `F02:149`（有界观测）、`F02:150`（任何测得超支完整保留）、`F02:169`/`:191`（原始 UART；串口损坏记录保留）、`03:1646`（RT-T36）、`F14:272`（日志丢失不能以“没有看到错误”认定停止）。`corrupt UART` 使原始证据不可复算，直接违反验证契约。

**修复边界.**
- 所有 UART 帧必须原子发布：direct/emergency report 要么经同一单写者/队列入队，要么先排空/暂停 pending 再写；不得与 pending 半帧共用 `LOG_SEQUENCE` 产生交织。
- 保留 `LOG_SEQUENCE` 单调、transport 帧格式与长度、所有 fault marker 及数值：`V020_SIGNED_TURN_PHASE_NS`、`V020_SIGNED_SLOWEST_SVC_NS`、`V0301_SIGNED_SERVICE_PHASE`、`V020_SIGNED_RESIDENT_OVERRUN`、`V020_STARTUP ... SECURE_DEGRADED`。不得删除/降级 fault 报告来消除 corrupt。
- 不改预算阈值；不改变 `Fault::Budget` fail-closed 语义。
- 允许文件（task-30）：`crates/kernel-core/src/console.rs`、`kernel/src/arch/aarch64/production/resident.rs`、`kernel/src/arch/aarch64/smp.rs`、必要 tests/host；避免 `signed_resident.rs`（DF04 拥有）。**`kernel/src/arch/aarch64/console.rs` 不在 task-30 的允许写清单内**，但 `log`/`try_log`/`LOG_SEQUENCE`/`enqueue_resident_frame` 都在该文件；若原子性修复必须改它，先向 lead 报备并与 DF04 协调，不得静默越界。

**验证判据.**
1. 最小确定性回归复现 seq91/92/93 交错（或等价的源抽取 harness）：修复后 `decode()` 所有帧完整，`loss=0`、`corrupt=0`、`buffer` 为空，序列号严格递增，所有 fault label 仍可达且数值不变。
2. 新增“pending 半帧 + fault report 并发/顺序”场景测试；既有 console 测试（`cargo test -p cyxia-kernel-core console`，以 lane 实际命令为准）与 `tests.host.test_signed_console_retry` 通过。
3. 原生 a1 budget-off rerun：**不得再是 `corrupt UART trace`**；按当前合同预期仍是 guest failure（Supervisor 777,049 > 500,000，`SECURE_DEGRADED`）。**B3 不会使 a1 变 PASS**；a1 的 actor 11 属 `Class::Coordination`（见 §4 的 U2），不是 O1 的 Decision 类；其配额是否调整需另行 owner 裁决。

### B4（P1 #7 排水部分）RT trace 排空饥饿 — bug fix，DF04

**诊断与证据.** a4 periodic-off guest probe 显示完成 19–25 个周期作业，UART 仅交付 0–4 个 `RT_COMPLETE`；`RT_TRACE_LOST a=2 b=2/42/3`；环 `RECORDS=128` 满（诊断 §3.4）。`queue_trace` 每次调用最多交付 1 条（`signed_business/realtime.rs:344-383`），只在 `queue_activity` 的 `Roles` else 分支且 `pending==0` 时调用（`signed_resident.rs:3967-3978`）；`EVIDENCE_WINDOWS=4`（`:160`）、`TX_BYTES_PER_TURN=64`（`resident.rs:37`），而事件帧 70–90 B，需 2 个 console turn/帧。慢 cadence 下（progress Δ8–9 窗）trace 排水不足。a4 已包含 `074e2f88` 的 `proof_window` 刷新（`:3939-3966`），但溢出仍发生。

**代码锚点.**
- 调度点：`signed_resident.rs:3922-3980`（`queue_activity`）、`:160`（`EVIDENCE_WINDOWS=4`）、`:3409,3748`（proof window 初始化/刷新）、`:3388-3391`（console quota 计算）、`:167-179`（`CONSOLE_TURN_NS=1_000_000`、`CONSOLE_GAP_HEADROOM_NS`、`MIN_CONSOLE_TURN_NS=125_000`）。
- trace 侧：`signed_business.rs:196-201`（`queue_realtime_trace`）、`signed_business/realtime.rs:26`（`RECORDS=128`）、`:33`（`TRACES`）、`:336-383`（`trace_pending`/`queue_trace`）、`:38-42`（`TRACE_BYTES`）。
- 观测环：`realtime/observation.rs:60-77`（`push` 饱和与 `lost` 粘性计数）、`:79-84`（`pending`）、`:92-127`（`try_deliver`；loss 事件 kind=8；失败入队保留记录与 watermark）。
- 出口：`resident.rs:37,141-164`（64 B/turn）；`crates/kernel-core/src/console.rs:9-30`（帧按 64 B 分块）。

**合同锚点.** `F02:149`（每 CPU 128 条有界观测队列；丢失观测使验证失败）、`F02:150`（预算与超支保留）、`F02:148`（100 ms 窗/90 ms 上限）、`03:1646`（RT-T36：热路径有界并报告丢失、不完整轨迹不得验收、关键义务不覆盖）。

**修复边界.**
- 在**既有 128 容量与既有 console/coordination 预算内**改善排水：在更多合格 console turn 排 trace、单 turn 多交付、公平轮转等；保持 `CONSOLE_TURN_NS`/`CONSOLE_GAP_HEADROOM_NS`/`MIN_CONSOLE_TURN_NS`、2 ms `KERNEL_COORDINATION_LIMIT_NS`（`role_budget_v0199.rs:17`）、100 ms 窗、2 ms 工作 + 2 ms 停止余量、`EVIDENCE_WINDOWS=4`、`TX_BYTES_PER_TURN=64` 不变（除非 owner 另行裁决）。
- 不静默提高 `RECORDS` 或改变 trace 事件/帧结构（归 O2）；`try_deliver` 的 loss 报告路径保留；失败入队不得提前推进 read/丢失水位；不得让 loss 覆盖关键义务（RT-T36）。
- 允许文件（task-31）：`kernel/src/arch/aarch64/production/signed_resident.rs`、`signed_business/realtime.rs`、`signed_business/realtime/observation.rs`、相关 tests/host；**不改** `console.rs`/`resident.rs`/`smp.rs`（DF03）与 verifier。

**验证判据.**
1. 确定性状态机/源码 pin 回归：D3 慢 cadence、D4 的 20 次 stop/cont、3 个 case 场景；断言排空过程中环占用不会积压到 128、`lost==0`。
2. 既有 `tests.host.test_realtime_observation`（持续溢出不饿死保留记录、拒绝保留队首、满 CPU 不饿死另一生产者、同作业结算顺序）与 `tests.host.test_f02_rt_evidence_drain`、`test_f02_media_recovery_headroom`、`test_f02_rt_media_topup_recovery`、`test_signed_console_retry` 全过。
3. 原生 RT rerun 三 case 无 `RT_TRACE_LOST`；若仍 loss，说明 128 容量或预算需 O2/O1 决策，不得以改 `check()` 或删 loss 记录过关。

## 4. owner 决策项（O1–O4）与相关未决/事实（U1、U2）

> O1–O4 **不是 bug fix**。它们要么改登记预算/资源 Schema，要么改验收协议/失败分类，要么改“丢失观测=失败”的合同。任何改动都需要 owner 显式裁决、设计/manifest 修订、旧失败保留与重跑；默认行为是**保持现状**。DF 对应 lane 只可提交证据与不改语义的安全优化。末尾的 U1 是未决诊断，U2 是另一项**真实 guest 超支事实**（`Class::Coordination`，不是 O1 的 Decision 类）；两者都不得写成已修复，U2 的配额是否调整同样需 owner 决定。

### O1（P1 #8）启动期 500 µs Decision 额度 — owner decision，DF05 → lead

**诊断与证据.** a4 三次 periodic-on 超支都发生在 `await_deterministic_control` 启动路径、`RT_ADMIT` 之前：actor 2 `685,344`（att1，service phase=Resolve）、actor 8 `510,963`（att3）、actor 2 `546,721`（att4），配额均为 `500,000`（诊断 §3.3）。诊断归因：固定 500 µs 全预付、不可抢占的同步 `0x50` service turn；`actual` 来自 QEMU PMU 的宿主线程 CPU 时间，正常约 68–386 µs，慢宿主膨胀到 511–685 µs；同 kernel + 同 QEMU 有 pass/fail 翻转。`Fault::Budget` 由 `settle_observing` 的 `receipt.actual_ns > grant.reserved_ns()` 判定（`signed_resident.rs:1374-1396`），不是计账算错。**注意：a1 budget-off 的 actor 11（Supervisor，`777,049 > 500,000`）不是 Decision 类超支**；其 trace 末行 `scope=0x804`（低 8 位 4 → `Class::Coordination`=3），对应 `reservation()` 把 Supervisor 映射到 `Class::Coordination` 500,000 配额（`signed_resident.rs:1934-1944`）。它见 §4 的 U2，不与 O1 混同。

**代码锚点.**
- `crates/kernel-core/src/control_plane/role_budget_v0199.rs:14`（`DECISION_DOMAIN_LIMIT_NS = 500_000`）、`:252`（`decision_credit`）、`:838`（域上限 overrun 检测）。
- `signed_resident.rs:1974-2031`（`minimum_decision_grant`）、`:2317-2334`（Decision grant 选择）、`:3200-3305`（`await_deterministic_control`，调用在 `:4684`）、`:1391-1396`（`Fault::Budget`）、`:2396-2415`（超支报告）。
- actor 映射：`role_manifest_v0199.rs:84-125`；服务相位：`signed_control.rs:466-473`。
- 启动/调度常量：`signed_resident.rs:188-203`（`CONTROL_DECISION_TURN_NS=400_000`、`CONTROL_DECISION_EXIT_NS=150_000`、`DECISION_ROLE_QUANTUM_NS=250_000`、`CONTROL_STARTUP_REGISTER_INGRESS_NS=200_000`、`CONTROL_STARTUP_NS=2_000_000_000`）。

**合同锚点.** `F13:557`（`decision_slot_us` 参考 500 µs）；`F02:150`（任何测得超支完整保留）；`F02:154`（`minimum_decision_grant` 等完整 Decision 额度、保留原控制面配额）；`F02:176`（QEMU 不代表硬件最坏时延）；`02:510-516`（QEMU/硬件证据分开）；`03:1650`（RT-T40：不把安全降级当按期成功）。`Fault::Budget → SECURE_DEGRADED` 是预期的 fail-closed 行为。

**为什么不是 bug fix.** `actual > reserved` 的拒绝正确，且是 `F02:150` 的合同要求；500 µs 是登记参考值，不是可顺手放大常量；把不可抢占同步 service 拆成多个短 turn 会改变协议/状态机与超支判定语义；允许部分 grant 或放松结算会削弱安全余量，属于静默放宽。诊断明确：**慢宿主触发 + 固定额度无 headroom + 启动 Resolve/Ingress 路径较重**，不是确定性逻辑错误。

**owner 必须裁决的选项（典型形式，可组合）：**
- **(a) 保持 500 µs 与完整 grant 语义**（默认）：只做不改语义的观测/轻量优化与受控宿主/重跑安排；慢宿主下的 `SECURE_DEGRADED` 仍是合法的 FAIL，而不是缺陷。
- **(b) 把启动期 0x50 service 拆成多个带独立结算的短 turn**：需协议/状态机设计、可能 ABI/调用顺序评审、设计与验收更新；不是单个 lane 的小改。
- **(c) 为启动阶段增加 headroom / 改 `DECISION_DOMAIN_LIMIT_NS` 或 reference profile**：属 `ResourceSchema`/`REF-A53-QEMU-4` 参考值变更，需设计所有者修订 F13/F02、重建 manifest、保留原失败、全量重跑（`F15:98/792`）。
- **(d) 将“慢宿主下 500 µs 超支”登记为已知限制/运行范围**：不得因此宣称门通过；须在设计与验收中登记适用范围。

**裁决前 DF05 的安全动作.** 允许文件（task-32）：`signed_control/native.rs`、`signed_control.rs`、`svc_bridge_v3.rs`、`role_budget_v0199.rs`（仅测试或无风险优化）、tests/host；**不得**改 `signed_resident.rs`（DF04）、`console.rs`/`resident.rs`/`smp.rs`（DF03）、verifier 或任何 500 µs/90 s/30 ms 阈值。若找不到不改变语义的明确小优化，就交付只读的逐子步骤证据与选项，不凭空大改。建议探针（诊断 §7.3）：安静/加负载宿主对比，同 kernel+QEMU 各 N≥5 次冷启动，记录 `V020_SIGNED_TURN_PHASE_NS`、`V020_SIGNED_SLOWEST_SVC_NS`、`V0301_SIGNED_SERVICE_PHASE` 与 PMU 放大；若 `slowest<500000` 仍超支则反驳该假设；在 scratch 临时调大限额观察不是修复、不可合入。

**验证判据.** 裁决前：`DECISION_DOMAIN_LIMIT_NS`、`minimum_decision_grant`、`settle_observing` 不变；`role_budget_v0199.rs` 的额度/拒绝测试（如 `:1497-1501`、`:1809`）与 `tests.host.test_signed_startup_wait` 等全过；任何优化须证明内容摘要、拒绝语义、结算一致。裁决后：设计/manifest 修订 + 新身份重跑 + 旧失败保留；新增测试覆盖新语义与越界拒绝。

### O2（P1 #7 容量部分）`RECORDS=128` / `52,432 B` 预算 — owner decision，DF04 → lead

**诊断与证据.** a4 periodic-off 的 128 条环确已饱和并写 `RT_TRACE_LOST`（诊断 §3.4）。现码：`signed_business/realtime.rs:26` `RECORDS=128`、`:33` `TRACES: [Trace<RECORDS>; CPUS]`、`:38-42` `TRACE_BYTES`；`CPUS=BUSINESS_CORES+1=4`（`signed_business.rs:313`）；`REALTIME_METADATA_BYTES = trace::TRACE_BYTES`（`signed_business.rs:57`）经 `kernel_metadata_charge()` 计入（`signed_resident.rs:88-117`，尤其在 `:96`）。`F02:149` 登记“调度器固定存储上限 52,432 B；启用实时目录时额外计入每 CPU 128 条有界观测队列；丢失观测会使验证失败”。`scheduler.rs:37-46` 注释 52,432=41,680+10,752；`SCHEDULER_METADATA_LIMIT_BYTES` 还加 GroupTelemetry/CompletionDebt/u64 等固定项（与本项扩容无关，但说明实际账本不是只看一个常量）。参考核算（按 a4 源码在宿主 64 位 rustc 上 `size_of`）：`Trace<128>`=4,136 B，×4=16,544 B，加 76 B 原子字段，`TRACE_BYTES=16,620 B`；这是编译期布局计算，不是设计册登记值。

**为什么是 owner decision.** 有界容量与“丢失可见/失败”是设计合同选择，不是 bug。修正排水（B4）应先尝试；只有排水仍不足才考虑扩容或改记录格式。扩 `RECORDS`、压缩事件、改环布局，都会改变 `TRACE_BYTES`/kernel metadata 账，必须重新核算准入与容量并更新设计/manifest，不能静默改常量。

**owner 选项：** (a) 保持 128/52,432，只做 B4（默认）；(b) 增加每 CPU 容量或压缩记录/帧（需重算 `TRACE_BYTES`、`kernel_metadata_charge`、准入上限与测试；更新 `F02:149`/manifest；旧失败保留）；(c) 引入有界摘要/聚合，而非扩容（与 O4 绑定，需新合同语义）。**验证判据：** 不变时 pin 128 与 `TRACE_BYTES` 账；变更时给出新布局核算、`kernel_metadata_charge`/准入更新、设计与 manifest 修订、全量重跑；不得只把 `RECORDS` 改大而漏计元数据。

### O3（P1 #5 与 90 s）90 s timeout、单次冷启动与环境慢分类 — owner decision，lead / verifier owner

**诊断与证据.** 验证器 `TIMEOUT_SECONDS=90`（`tools/verify_v0303_realtime_default.py:48`）；deadline 在 `Popen` 之后只算一次（`:922-924`），capture 循环到 deadline 为止（`:929-957`）；budget `candidate()` 要求恰好 1 个 `RT_STOP` 且其后 ≥2 个 progress（`:911-918`）；`run` 的 plan 预登记 `runs_per_case:1`、`timeout_seconds:90`（`:1050-1058`），无重试/阈值选项。`F02:169` 要求“每个场景只启动一次，保留失败记录”；`F02:176` 说明 QEMU 观测范围；`F15:98/792` 要求阈值预冻结、事后放宽须新修订并重跑、保留原失败；`RT-T37` 不允许删失败或改阈值（`03:1647`）。a3 budget-off 的 90 s 到期来自 evidence drain/慢宿主假设（`U1`），不是 QMP 协议卡死。

**为什么是 owner decision.** 加大 90 s、为失败 case 增加重试/采样、或新增“环境慢/无法判定”结果类别，都会改变预登记协议、失败分母与验收语义；诊断 §6 #5 明确这种分类需设计所有者批准，且**绝不能把失败改 PASS**。超时/单次冷启动已是合同与 plan 字段，不是实现 bug。

**owner 选项：** (a) 保持 90 s + `runs_per_case=1`（默认；超时仍 FAIL；通过受控 runner/负载管理降低触发，不改合同）；(b) 修订为预登记的多次采样/重试协议（全部分母保留、旧失败保留、重跑新修订）；(c) 新增环境慢/不判定分类（非 PASS，需预登记 host 遥测门限与设计批准）。**红线：** 不得静默延后 deadline、不得只重跑失败 case、不得把 deadline 续期、不得删除失败记录。**验证判据：** 不变时用测试 pin `TIMEOUT_SECONDS=90` 与 `runs_per_case=1`；变更时必须有设计/manifest 修订，所有 attempt/原失败留存，旧 PASS 身份不保留，并重跑。

### O4（F02:149、RT-T36）trace loss 规则 — owner decision（默认红线），lead / 设计所有者

**诊断与证据.** 现行合同：`F02:149` “丢失观测会使验证失败”；`03:1646` RT-T36 “热路径有界并报告丢失；不完整轨迹不得验收通过；关键义务不覆盖”；`03:1647` RT-T37 不允许删失败或改阈值；`F14:272` “日志丢失时不能以‘没有看到错误’认定停止”。验证器在三处执行：`payload_row` 遇 `RT_TRACE_LOST` 直接报错（`tools/verify_v0303_realtime_default.py:90-94`），`decode()` 要求无 loss/corrupt/buffer（`:104-111`），`check()` 再拒 `RT_TRACE_LOST`（`:209-213`）；`RT_LABELS` 含 `RT_TRACE_LOST`（`:63-64`）。诊断确认 `RT_TRACE_LOST` 是 guest 自己的溢出记录，不是宿主丢字节；可恢复前缀 `check()` 可 PASS，但**按现行合同，观察到 loss 的完整轨迹仍必须判 FAIL**——这是合同从严，不是 verifier 伪造。

**为什么是 owner decision.** 把 loss 改成 warning、允许“必需事件已交付后”的尾部 loss 通过、或引入有界摘要/聚合证据覆盖，都是在改变“不完整轨迹不得验收通过”和失败语义（RT-T36、RT-T37）。这类变更必须由设计所有者明确批准并改契约/manifest，不能由修复 lane 顺手做。

**owner 选项：** (a) 保持严格 FAIL（默认；`F02:149`/RT-T36 不动）；(b) 定义显式的有界 loss 摘要/聚合策略并修订 RT-T36（须说明哪些关键义务不可被覆盖、何时 loss 可容忍、如何验真）；(c) 引入“证据不完整/环境问题”非 PASS 分类（与 O3 联动）。**红线：** 不得把 `RT_TRACE_LOST` 从 `RT_LABELS` 删除、出 `check()`、降级为 warning，或把 loss 的 `try_deliver` 路径改掉；不得以截断前缀/删失败记录掩盖。**验证判据：** 不变量不变时既有负例（`tests/host/test_v0303_realtime_default.py:550-559` 等）保持失败；若裁决修订，则新增对应正/负例、保留旧失败、修订 manifest，并证明关键义务不被覆盖。

### U1（P1 #9）a3 budget-off 的 90 s QMP timeout — 未决诊断，DF07

**事实与两种假设.** a4 att3 budget-off：90 s deadline 到期时仅交付 `RT_ADMIT`，UART valid（`lost=0,corrupt=0,pending=70`），无 `RT_LIMIT`/`RT_ANCHOR`/`RT_STOP`；QMP 无未回复请求（最后 `ringbuf-read id=1770` 后 `stop id=1771`，回复在 STOP 后到达）；普通 progress window 372→889（37.2→88.9 s），RT 任务进度冻结（诊断 §3.5.2）。这与“宿主慢/证据排水饥饿”一致，但不能排除“guest 活性停顿”（诊断 §4.1 第 5 条，置信低/中）。

**为什么未决.** 现有 artifact 只有 `RT_ADMIT` 与冻结的 RT probe，缺少 per-role RT trace 明细，无法区分“RT 仍在运行但 trace 未排水”与“RT 实际停在某处”。a3 的失败形态是 90 s deadline 命中，不是确定的 guest 违约证据；也不能因为 B4 修了排水就宣称 a3 已修。

**下一步判据（DF07，只读报告/可选测试）.** 在隔离的快/慢宿主复跑（或读取新 artifact），记录：`V020_SIGNED_CPU_BUDGET_TRACE` 的 class/role 分布与时间线、probe2（slot2 RT 探针）的时间序列、UART window progress、QMP read/stop/cont 次数。判据：若 probe2 前进且 budget trace 显示 RT 有 turn → 偏“证据排水饥饿/宿主慢”；若 probe2 冻结且无 RT turn → 偏“guest 活性停顿”，转对应 lane。B4 集成后必须重跑一次；在未决前不得写成 “RT 违约” 或 “已修复”。DF07 只写分析报告/可选确定性测试，不改产品/verifier。

### U2（§3.5.1）a1 的 Supervisor `Class::Coordination` 超支 — 真实 guest 超支，不属 O1 的 Decision 类

**事实.** a4 att1 budget-off 的 `V020_SIGNED_CPU_BUDGET_TRACE` 末行 `end_cpu_tick=1,538,159,074`、上一行 `1,537,382,025` → actual `777,049`、`quota=500,000`、`scope=0x804`（低 8 位 4 → class 3=`Class::Coordination`）、actor `11`（Supervisor）。`reservation()` 把 `Role::Supervisor` 映射为 `(Class::Coordination, 0, 500_000)`（`signed_resident.rs:1934-1944`），所以这是**协调类 500,000 ns 配额的真实超支**，不是 O1 的 500 µs Decision 类（虽然数值相同）。当前该事件被 UART 交织掩盖（B3）。

**判定.** 真实 guest 超支，`Fault::Budget` 正确；不是 verifier 假阳性，也不是 O1 的同一机制。B3 只让证据完整：修复后该 case 应清楚显示 actor 11 超支与 `SECURE_DEGRADED`，**不会因此变 PASS**。是否调整 `Class::Coordination` 的 500,000 配额/启动或运行期 headroom、或把它登记为已知运行范围，属于**另行 owner 裁决**（与 O1 的预算问题同类但预算域不同），不得顺带改常量。**验证判据：** B3 后 trace 行可解码为 class 3/actor 11/quota 500,000/actual 777,049；不得被错误归为 Decision 或写成已修复；若 owner 调整该配额，须按 O1 同样流程修订/重跑/保留失败。

## 5. 不可静默放宽的红线

| 编号 | 红线 | 依据 |
| --- | --- | --- |
| R1 | **固定阈值不变**：500 µs Decision、500,000 ns Coordination/Optional 角色配额（a1 的 Supervisor 属此类，见 U2）、30 ms Q、400 ms D、500 ms T、100 ms 窗/90 ms 上限、4 ms native turn、2 ms 工作 + 2 ms 停止、2 ms kernel coordination、90 s deadline。任何调整须 owner 修订 + 重跑 + 保留原失败。 | `verify:38-48`、`role_budget_v0199.rs:14-18`、`signed_resident.rs:1934-1944`、`F02:148-151`、`F15:98/792` |
| R2 | **`RT_TRACE_LOST` 仍是硬 FAIL**：不删标签/不解码丢弃、不 `continue`、不改 `check()`、不把不完整轨迹判 PASS。 | `F02:149`、`03:1646`、`verify:93,213` |
| R3 | **每场景一次冷启动、无 test-level 重试**：deadline 只算一次且不续期；失败记录保留；不得删 case 或只重跑失败。 | `F02:169`、`F15:98`、`verify:922-924,1050-1058` |
| R4 | **不得静默扩 `RECORDS=128`/`52,432 B`/trace 布局**：容量或格式变化须 O2 裁决，重算 `TRACE_BYTES`/`kernel_metadata_charge` 与准入，更新设计/manifest。 | `F02:149`、`realtime.rs:26,38-42`、`signed_resident.rs:88-117` |
| R5 | **`verify_probe` 的 RT 断言不得放松**：只有 slot2 是 RT，必须 `completed==total==wake==0` 且 `progress<terms`；GENERAL 允许 `completed>0`、`wake>0`，但仍校验 `magic`/`terms`/`reserved`/`progress`/`total==T(T+1)/2`。不得把“全部探针放行”当修复。 | `verify:316-329,542-544,945-947,997-998`、`F15:580-591` |
| R6 | **UART 原子性不得以丢帧/删 fault 为代价**：保留帧格式、`LOG_SEQUENCE` 单调、所有 fault marker 与数值；不得把真实超支因 evidence 修好就视为 PASS；a1 修复后仍应显示 Supervisor 超支。 | `F02:149-150,169,191`、`03:1646`、`console.rs:140-160` |
| R7 | **capture 边界不得靠截断/半帧/丢尾制造 PASS**：不得降低 `check()` 的 release/deadline/CPU 对账/`current is None`/`completed>=3`；progress 只认 `RT_ANCHOR` 之后；停止必须完整帧；超时仍 FAIL；共享 `freeze_complete_capture` 变更须回归 Linux process。 | `F02:149,169,191`、`03:1646`、`verify:184-201,911-949`、`fixture:957-983,1327` |
| R8 | **trace 排水只能在既有预算/容量内重排**：不改 console quota MIN、2 ms coordination、100 ms 窗、`EVIDENCE_WINDOWS`、`TX_BYTES_PER_TURN`；不得丢已保留记录、提前推进 read/loss 水位、伪造 loss 清零或覆盖关键义务。 | `F02:148-150`、`03:1646`、`observation.rs:92-127`、`resident.rs:37,141-164` |
| R9 | **QEMU 身份/attestation 不得放宽**：不改 pinned source/patch/version、不降级 attestation、不用重试或改阈值“修” flake；E1 只加可复现性与 host 遥测；任何分类进门须 O3。 | `verify:1018-1037`、`F02:169,176`、`02:510-516` |
| R10 | **安全降级不得当按期成功**：`Fault::Budget → SECURE_DEGRADED` 保持 fail-closed；不得吞掉 overrun 或把它改写成 PASS。 | `F02:150`、`03:1650`（RT-T40）、`signed_resident.rs:1391-1396` |
| R11 | **不提升门**：本文件不改 manifest；仍 `Proposed`、`G0=REVIEW_PENDING`、`G1=NOT_READY`、`G2/G3/G4-QEMU/G5-ARCH=NOT_RUN`、`formal_MODEL_CHECK=NOT_RUN`、`runtime_tests_executed=false`；`RF-T02`、`RT-T36/37/38` 仍 `NOT_RUN`；QEMU 单次 PASS ≠ RT-P2/RT-P3。 | `manifest.json:2-15`、`03:234,1646-1648`、`02:510-516`、`F02:176` |
| R12 | **阈值事后放宽须新修订、重跑、保留原失败**，不能保留原 PASS 身份；不得删失败或只报告成功分母。 | `F15:98,792`、`03:1647`（RT-T37） |
| R13 | **lane 变更边界**：只改各自允许文件；改 kernel 源后由 DF10 做 SG-1 重绑（合法 `ports/chromium/...` + design mirror + manifest/SHA256SUMS）；DF09 不改这些。 | task-28..36 允许写清单；`a4f7d2b3` 的 SG-1 提交说明 |
| R14 | **U1/a3 未决不得定论**：未取得探针前不得写成“RT 违约”或“已修复”；不得用删/改失败记录消灭它。 | 诊断 §3.5.2、§8 |

## 6. 验证判据与关闭顺序

### 6.1 分层判据

| 层 | 需要什么 | 判据 |
| --- | --- | --- |
| L1 确定性宿主回归 | B1–B4 各自的合成/状态机/源 pin 测试；既有相关 host suites | 全绿；负例仍拒绝；阈值与 loss 门未被删除；`git diff` 只含允许文件 |
| L2 既有 artifact 回放 | a4 att4 budget-off（B1）；a4 att2 periodic-on / att4 periodic-off 的冻结前缀（B2）；a4 att1 的 UART 交错 fixture（B3） | budget-off replay PASS；前缀 `check()` PASS 且无 `RT_TRACE_LOST`；交错 fixture 复现后修复不再 corrupt、fault marker 完整 |
| L3 原生 RT rerun | 候选集成后运行 `rt-default` 三 case；使用既有 `verify_v0303_realtime_default.py run`（**不改** timeout/plan） | 三 case PASS；无 `RT_TRACE_LOST`/UART corrupt/overrun；独立 `replay` 一致；失败 attempt 保留 |
| L4 稳定性（诊断建议） | 受控宿主的重复验证 | 诊断 §7.5 建议：**连续 3 次全 PASS** 才可讨论门状态；这不是现有合同阈值，若作为门须预登记；当前未执行 |
| L5 正式门 | owner 完成设计/manifest 修订与正式记录 | 在此之前 `RF-T02`/`RT-T36/37/38` 仍 `NOT_RUN`；不得把 QEMU 单次结果升级为 RT-P2/RT-P3 |

### 6.2 必跑命令（由各 lane/DF10 执行，DF09 未运行）

```sh
# B1/B2 相关 host；B1 之后 DF02 才可动这两个文件
git cyx-run env PYTHONPATH=tools:tests/host:. python3 -B -m unittest tests.host.test_v0303_realtime_default -v

# B4 / trace / console 相关
git cyx-run env PYTHONPATH=tools:tests/host:. python3 -B -m unittest \
  tests.host.test_f02_rt_evidence_drain tests.host.test_realtime_observation \
  tests.host.test_f02_media_recovery_headroom tests.host.test_f02_rt_media_topup_recovery \
  tests.host.test_signed_console_retry -v

# 既有 artifact 回放（a4 att4 budget-off；路径以实际 artifact 解压位置为准）
git cyx-run python3 -B tools/verify_v0303_realtime_default.py replay \
  --input <a4-att4-budget-off-capture> --case budget --control-plane off

# 原生 rerun（CI 使用 .github/workflows/v0303-realtime-trial.yml 的 rt-default job；不改 timeout/plan）
python3 -B tools/verify_v0303_realtime_default.py run \
  --qemu "$QEMU_SOURCE/build/qemu-system-aarch64" --qemu-source "$QEMU_SOURCE" --output "$OUT"
```

注意：`git cyx-run` 与 ext4/Darwin 路径以执行 lane 的实际报告为准；DF09 只写文档，未执行上述命令、未运行 QEMU/构建。原生 rerun 必须在修复集成后的同一新候选上做；不得拿旧 artifact 或旧 attempt PASS 充当修复验证。

### 6.3 关闭时的最低证据（建议由 DF10/lead 汇总）

- 四个 bug fix 的 diff 只触碰允许范围，且每个都有对应确定性回归；B1/B2 的 artifact 回放结果、B3 的 UART 交错 fixture、B4 的状态机/源 pin 证据齐全。
- 新候选的 `rt-default` 三 case 全 PASS，且 `replay` 与 capture 一致；无 loss/corrupt/overrun；失败记录仍在。
- O1–O4 要么明确“维持现状（并接受相应失败为合法 FAIL）”，要么有 owner 裁决记录 + 设计/manifest 修订 + 重跑/旧失败保留。
- SG-1：DF03/DF04 改 kernel 源后，`ports/chromium/*`、design mirror、`manifest.json`/`SHA256SUMS.txt` 按既有流程重绑（`tools/verify_v0303_consolidated.py --refresh`），并跑 binding freshness；不能手改摘要。
- 正式门状态只由 owner 更新；本文件与 QEMU 单次 PASS 都不能替代。

## 7. 变更边界（按 lane）

| lane | 允许写（task-28..36） | 约束/备注 |
| --- | --- | --- |
| DF01 | `tools/verify_v0303_realtime_default.py`、`tests/host/test_v0303_realtime_default.py` | B1 slot 作用域；不得改阈值/`check()`/loss 门；DF02 需等其集成 |
| DF02 | 同上（DF01 后）+ 如需改动共享 `freeze_complete_capture` 的 `tools/v0303_linux_process_fixture.py` 与对应 test | B2 边界；先报 lead；回归 Linux process 调用者；不改产品 |
| DF03 | `crates/kernel-core/src/console.rs`、`kernel/src/arch/aarch64/production/resident.rs`、`kernel/src/arch/aarch64/smp.rs`、必要 tests/host | B3；避免 `signed_resident.rs`；`kernel/src/arch/aarch64/console.rs` 不在允许清单，需 lead 协调 |
| DF04 | `kernel/src/arch/aarch64/production/signed_resident.rs`、`signed_business/realtime.rs`、`signed_business/realtime/observation.rs`、相关 tests/host | B4；不改 console/resident/smp/verifier；不静默扩容量/预算 |
| DF05 | `signed_control/native.rs`、`signed_control.rs`、`svc_bridge_v3.rs`、`role_budget_v0199.rs`（仅测试/无风险优化）、tests/host | O1；不改 `signed_resident.rs`/console/resident/smp/verifier；不改阈值 |
| DF06 | `.github/workflows/v0303-realtime-trial.yml`、`tools/realtime_ci_inputs.py` 及其 QEMU build helper、相关 CI tests | E1；不改 RT 判定/阈值/重试；不弱化 attestation |
| DF07 | 仅分析报告/可选确定性测试 | U1；不改产品/verifier |
| DF08 | 新增 tests/host 文件/fixture（DF01/03/04 集成后） | 不重复各 lane 已写测试；不改产品/verifier |
| DF09（本文件） | **仅** `docs/implementation/f02-rt-default-diagnosis-fixes-20261219.md` | 只读设计+代码；不改设计/manifest/源码/测试/工作流；不 push |
| DF10 | 集成 worktree，cherry-pick + 审核 + 测试 + SG-1 重绑 + push | 不得直接改 L1、不把未验证门写成通过 |

- 本工作树的设计身份：session 基线 `a4f7d2b3` 已含 SG-1 重绑；DF09 未改 `docs/design/v0.30.3/`（manifest sha256 `1c5584e7…`、F02 `8fe676ed…`、03 `8dd4db17…`、F15 `b0d77d31…`）。任何 DF03/DF04 的 kernel 源改动都会改变 Chromium 的绑定源摘要，DF10 必须按 SG-1 流程重绑，否则 `test_chromium_binding_freshness` 等会失败；不要用改 manifest 的方式掩盖未测试的实现。
- 设计册/manifest 的修改权在 owner；本文件只提供映射与红线，不是变更批准。

## 8. 未验证项与残余

- **未运行 QEMU/未构建**：诊断报告与本文均基于既有 CI artifacts、GitHub API 日志和只读 Python 解码/前缀重放；没有新的本地端到端复现、逐子步骤 PMU profile 或修复后的原生验证。attempt 5 的 PASS 是诊断对象之一，不是修复证据。
- **U1/a3 未决**：budget-off att3 的 90 s QMP timeout 底层机制未唯一确定（证据/drain 饥饿 vs guest 活性停顿）；尚无 per-role RT trace 明细；DF07 需用 probe2 时间序列、budget trace class/role 分布、UART window progress、QMP read count 区分。在未决前不得写成 RT 违约或已修复。
- **a1 超支未分解**：Supervisor `777,049 ns` 由 trace 末行推算（serial 末尾被 UART 截断）；属 `Class::Coordination` 500,000 配额（见 U2），不是 Decision 类。逐子 syscall/Resolve/Ingress 归因未做；B3 修 UART 后该 case 预期仍为 guest budget failure。
- **O1 组成未分段**：启动 `Resolve`/`Ingress` 的 650–685 µs 组成（recheck、SHA-256、bridge register）未有逐步骤 profile；安静的/加载宿主 N≥5 的对照尚未做；500 µs 参考值是否调整未裁决。
- **QEMU 非确定性未验证修复**：`PYTHONHASHSEED=0` 尚未验证能让 binary 完全可复现，也未证明其与计时完全无关；当前只知 PMU/CNTPCT 函数字节一致、同 binary 可 pass/fail。DF06 的改动未在真实 Actions 验证。
- **宿主速度相关性是观察**：没有 runner loadavg/steal/CPU 型号，速度代理是 63-test 耗时与 job phase；att4/att5 是不同 worker UUID，不能做因果隔离。
- **B1–B4 的修复尚未落盘**：本工作树仍为 `a4f7d2b3`；本文的验证判据是待执行清单，不是结果。DF03/DF04 对 kernel 的改动、SG-1 重绑、原生 RT 三 case rerun、连续 3 次 PASS 建议均未执行。
- **正式门仍 NOT_RUN**：设计 manifest 仍 `Proposed`，`G0=REVIEW_PENDING`、`G1=NOT_READY`、`G2/G3/G4-QEMU/G5-ARCH=NOT_RUN`，`formal_MODEL_CHECK=NOT_RUN`，`runtime_tests_executed=false`；`RF-T02` 与 `RT-T36/37/38` 仍 `NOT_RUN`。本文不改变这些状态。
- **DF09 自身验证**：仅写本文件；未运行任何测试/构建（`git diff --check` 与范围核对见提交说明）。所有 `file:line` 以 `a4f7d2b3` 为准；集成后需按符号重锚。

## Addendum（2026-12-19，OW04）

Owner 已批准并实施 O1–O4：O1 启动期 Decision headroom 1.5 ms（仅 staged cold-start 的 `await_deterministic_control`，稳态 500 µs；`a5edcac8`）；O2 `RECORDS` 128→192（`eb7d1a16`，含 metadata 账与 native-fork-vm+RT 合成混合 2,862 B 超界残余）；O3 保持 90 s / `runs_per_case=1` 并新增非 PASS `failure_class`，O4 保持 `RT_TRACE_LOST` 严格 FAIL（`741e5c9d`）。设计同步见 F02:149/154、F11:154、F13:557、03 RT-T36/T37 注、04 与[owner 决策记录](f02-owner-decisions-20261219.md)。本文的原始诊断、历史失败、红线与未验证项保留为裁决前记录，不重写为 PASS；未跑 native 复跑，正式门状态不变。
