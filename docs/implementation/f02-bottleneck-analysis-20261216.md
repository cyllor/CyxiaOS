# F02 瓶颈分析报告（2026-12-16）

| 项 | 内容 |
| --- | --- |
| 登记 lane | L10（文档/追溯，不编辑生产源码） |
| 分支 / 工作树 | `work/f02-l10-trace` · `/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-f02-l10-trace` |
| 基线 HEAD | `58448207e3a717a8840534f4f48f69b36a0b0118`（Merge github/work/v0303-unified-integration through PR #362） |
| 配套登记 | [refactoring-r1-map.json](refactoring-r1-map.json) 新增段落 `f02_bottleneck_lanes_20261216`（只增，历史条目逐字节保持） |
| 范围声明 | 本报告是对既有固定证据的静态综合与追溯登记。本 lane 未运行 Guest、未重跑 CI、未修改生产源码、未更改任何预算/判据/验收状态；全部数值引自下列证据文档或标注为本次只读环境观测，不虚构未运行的结果。 |

## 0 摘要

| 项 | 优先级 | 已确认事实（一句话） | 根因状态 | 方案 | 实施/取证 lane |
| --- | --- | --- | --- | --- | --- |
| P0-A CPU0 kernel Coordination 2ms 子额 vs 控制面工作量 | P0 | 19f6 八例 post-Ready 均在末窗最后一段 scope-0 gap 首次越过 2,000,000ns 子额，仅超 2,059–16,754ns；7bb6a02 CI 同族超 1,234ns | 计量拒绝机制已确认；2ms 空唤醒路径为源码联系的主因，"可避免重复工作"待证 | S1 事件化握手 | L1（实施）+ L9（取证） |
| P0-B 启动媒体零后缀扫描 × Recovery 供给速率 | P0 | runtime-thread 60s 捕获内 600 笔 Recovery 供给未走完启动扫描；b65 360s 诊断 1324 批次仍 FAIL | 供给速率机制已确认（8ms/100ms、逐块计量、耗尽等边界）；扫描总工作量未实测 | S2 批量化/重叠 | L2 |
| P0-C 启动等待 phase4→phase1 归因不明 | P0 | r3 单段等待 CPU 2,054,725ns 超 2ms 子额；最大 CPU 差在 phase4→phase1（2,002,540ns / wall 3,152ns） | 未定位；非同时采样，不能断言 PMU 错误 | S3 归因探针+跨宿主对照 | L1（探针）+ L7（跨宿主） |
| P1-A 元数据 512KiB 门 | P1 | jit-tombstone 557,082B（超 32,794）、fork-vm 566,850B（超 42,562）仍被启动容量门拒绝；dynamic-epoll 已修至 509,693B | 已确认（原 signed ELF 只读报告 + 生产 check_charges） | S4-a 全组合编译门 + S4-b 稀疏表示 | L3 / L4 |
| P1-B CPU0 职责集中 / 统一核池未落地 | P1 | F02-01 OPEN：完成供给新接口无原生调用者，GENERAL-only，RT 共存 Unsupported | 已确认（宿主验证边界内的能力缺口） | S5 调度器侧接线 | L5 |
| P2 动态退场 CPU2 PANIC | P2 | CI post-Ready Coordination 越限后 CPU2 退场 PANIC_STOP；Linux state4/exit125 而 CPU2 RETIRED 未置位 | 发布顺序缺陷方向已确认；具体 guard 与操作数 UNKNOWN | S6 取证+有界修复 | L6 |
| 环境 | — | MacData 曾 99% 满，tmp 清理后余 65Gi；VirtualHost 95%；缓存卷 du 超时（历史观察） | 环境事实 | 外置路径纪律 + L8 审计 | L8 |

## 1 纪律红线与记账规则

本报告及全部 lane 登记遵守：

1. **不提额**：kernel Coordination 2,000,000ns 子额、Coordination/Recovery 等 8,000,000ns 类别上限、70,000,000ns 总上限、Recovery 8ms/100ms 供给、512KiB（524,288B）KernelMetadata 门、120s/60s 捕获期限均不改（常量身份见 `crates/kernel-core/src/control_plane/role_budget_v0199.rs:13-19`）。
2. **不重分类**：scope-0 gap、paid kernel Coordination、paid role Coordination、paid Recovery 的记账类别与跨窗保守归属规则保持原样；不得把等待墙钟当 CPU、不得把 gap 改记 Recovery。
3. **不降判据**：原判定器、capture 期限、失败判据与 sealed 要求保持；未 sealed 的诊断前缀重放不构成正式 native verifier PASS。
4. **QEMU 不外推**：模拟运行只描述该次运行，不证明实体最坏执行时间或硬实时资格。
5. **旧失败保留**：19f6、6d287、b65、7bb6a02 的全部 FAIL、NOT_RUN、OPEN 状态不因本报告或 lane 登记改变；取消的运行不建立运行时结论。
6. **分母分别记账**：主包 199 继承项 + 8 架构候选（目录合计 207，是登记数不是通过数）、LA-T 19 组、BP-T 124 独立 case、RT-T 66（278 项义务）、RF-T 18、SEC-P 13 各自独立，不相加充通过数；宿主 Rust/Python/包装/负控计数不重复相加。
7. **文档登记 ≠ 运行证据**：本报告的 lane 映射与 JSON 登记是追溯关系，不冒充任何运行结论。

## 2 P0-A：CPU0 kernel Coordination 2ms 子额 vs 控制面工作量

### 2.1 证据（全部为固定提交的原件重放，非新运行）

- 基线 `19f6e3cf796a0b695b6cd8a70cb3e7263f3f0b6a`（tree `ef119e62…`），Native owner run 49366991981 的 8 份 post-Ready 样本。按原 ledger 方法重放 15,718 条可见记录，**8/8 都在末窗最后一段 scope-0 gap 才首次越过 2,000,000ns 累计子额**；UART `COORD_OVERRUN a` 只是最后一段 actual，不是整窗累计。
  证据：`docs/implementation/evidence/f02-native-ci-diagnosis-20261215/coordination/coordination-window-analysis.md:7`、`:24-31`。
- 越限幅度极小：jit 2,059 / provider 9,463 / provider-dynamic 5,575 / runtime-continuation 7,315 / runtime-fork 5,341 / runtime-parallel 7,876 / runtime-arena 5,433 / runtime-epoll 16,754 ns（同上表）。
- 末窗 scope-0 gap **30–99 段、合计 1,403,445–1,652,720ns（约 1.40–1.65ms）**，与 paid kernel Coordination 共同消耗 2ms 子额；Coordination 总类别累计 2,156,263–2,286,447ns、全类别 2,185,589–3,040,645ns，均低于 8ms/70ms 上限——越限的是独立子额（`coordination-window-analysis.md:33` 及末窗贡献表）。
- WaitProbe：7/8 的 latest wait `fault=1` 且 CPU 差精确等于最后 UART `a`；jit 的 latest wait 成功（43,441ns）后两个 gap 4,910/4,839ns，后者触发越限（`coordination-window-analysis.md` 等待探针表）。
- 同族 post-Ready 越限在 `7bb6a02dc3f0a6786dc0f98390f8b216ce1aec20` 的 CI（run 49384996488，dynamic-epoll）复现：末窗 1,997,617 + 3,617 = **2,001,234ns，超 1,234ns**，crossed=false，所有 paid turn 不过额（`docs/implementation/f02-dynamic-vm-native-20261215.md:123`）。
- 全部 paid turn 未超自身 quota/deadline、无跨窗结算；八份 trace 均未 sealed，重放只是内部一致的失败诊断前缀（`coordination-window-analysis.md` 可见范围节）。

### 2.2 根因状态：机制已确认，主因源码联系，尚余待证部分

- **已确认**：拒绝机制是 kernel Coordination 2ms 累计子额在末段 gap 被触发；计费本身正确（Rust 原方法重放与独立 Python 逐行一致，lifetime charge 精确等于首末 CPU tick 差）。
- **源码联系的主因**：原 `run_tasks` 在 `settlement_poll_needed()` 为真时把下次 wake 缩至 `now + SETTLEMENT_WALL_NS`（2,000,000ns）；该谓词条件是**业务 epoch 活跃 OR settlement 被占用**，并不只检查当下是否存在待完成记录（19f6 源码 `signed_business.rs#L82`、`signed_resident.rs#L3256`；当前 HEAD 对应 `kernel/src/arch/aarch64/production/signed_business.rs:144-147`、`signed_resident.rs:2512`）。业务活跃期间每 2ms 的空唤醒都经 `idle_until`/`wait_until` 计入 scope-0，累积吃满 2ms 子额。等待使用 timer+WFI，**不是忙等待**（`coordination-window-analysis.md:83-91`）。
- **待证**：业务仍活跃但无可处理 settlement 时，固定唤醒是否产生本可避免的重复工作；最大 scope-0 段（281,030–604,223ns）缺少逐段调用 PC 与 pending 状态，不能全部改名为 settlement poll。证据文档明确"尚未证明导致执行开销或唤醒频率的根因"，本报告不越过该边界。

### 2.3 PR #362 已部分缓解（当前 HEAD 源码只读核对）

PR #362（`4ea55931` bound snapshot work and notify CPU0 of stopped dispatches；`ca2fc673` reserve full publisher input turns and reduce CPU0 settlement work）在 HEAD 落地：

- **RT 通知**：RT worker 每次发布后经 SGI 11 通知 CPU0（`signed_business.rs:64` `SETTLEMENT_WAKE_IRQ=11`、`:110-115` `notify_settlement`、`signed_business/settlement.rs:209` 调用、`kernel/src/arch/aarch64/smp.rs:516` 接收分支）；RT 目录空 mailbox 不再需要 timer 探测。
- **GENERAL 分级退避**：GENERAL-only 目录按剩余 kernel Coordination 额度分级——`>1/2` 或新窗 2ms、`>1/4` 4ms、`>1/8` 8ms、其余退回窗边界 wake；有 pending 仍保留原 2ms 重试；本窗 Recovery 不足以再发完整 grant 时保持边界 wake（`signed_resident.rs:3580-3618`）。
- **谓词未改**：`settlement_poll_needed()` 仍是 epoch 活跃 OR occupied（`signed_business.rs:144-147`）。
- **缓解不等于关闭**：`ca2fc673` 提交说明记录 "Ordinary cold boot and the default signed matrix still fail locally"；`4ea55931` 记录 "Native testing still exposes intermittent startup and coordination overruns on the Darwin host"。HEAD 上的默认 RT 现状取证由 L9 负责，本报告不预支其结果。

### 2.4 方案 S1：事件化握手（不能只缩谓词）

依据 `docs/implementation/evidence/f02-dynamic-vm-native-20261215/settlement-wakeup-review/settlement-wakeup-review.md`（审核源码固定 `df740b640fef34e184c1f2d1827ae240d24a27bb`，静态安全检查，未运行）：

- **结论**：不能只把 `settlement_poll_needed()` 改成 `pending()` 或 `occupied()`（`:5`）。现有通知是 SEV、CPU0 等待是 WFI；2ms wake 正是覆盖"空检查之后 worker 才发布 retained settlement"的保障。静态竞态顺序：CPU0 见空 → 选远 wake → worker Release PENDING → SEV → CPU0 WFI，无 settlement IRQ 可打断；1ms rearm 不能补上竞态。
- **四点最小安全切入点**（`:35-38`）：
  1. `settlement::submit` 完成原 mailbox 发布后提供 CPU0 可观察的可靠唤醒；不改 COMPLETE 回执方向，worker 既有轮询保持。
  2. `Budget::idle_until / wait_until` 最后空检查与休眠之间建立握手，覆盖 worker 尚在执行、WRITING 未完成、刚发布、通知在 WFI 前已消费的所有次序。
  3. 接入已注册物理 CPU0 target 的有界通知处理；IRQ 只确认/记录唤醒，不取 Scheduler gate、不 apply、不发结算回执、不授新预算；重复/合并 IRQ 幂等。
  4. 只有可靠通知成立才允许空队列用较远 deadline；PENDING、gate Busy 或通知不可证时继续原有限重试；退路必须在允许长 idle 前成立。
- **必须保持的不变量**：custody 与一次应用（PENDING→CLAIMED→APPLIED→COMPLETE→EMPTY）；独立付费（100,000ns CPU / 2,000,000ns wall Recovery grant，apply 后先结算同一 grant 再 Release COMPLETE）；2ms 是空闲 retry wake 上限而非端到端 WCET；RT finished time 取实际 apply 时刻（晚发现影响 deadline/periodic 判定，不得用请求时间掩盖）；中断兼容（EL1 foreground/WFI/paid EL0/terminal stop/TLB IRQ 重叠）；合并与关闭竞态；新通知开销仍入原 CPU0 计量——事件化不保证必然通过 2ms 门。
- SGI 设施现状：GIC 有 `send_sgi`，SGI13/14/15 已服务 VM stop/TLB/terminal stop，不可复用；virt domain 的 SGI0 mailbox 未接入 signed-native 且只允许 CPU0 发送。WFE 替换需独立证明 event 清除/发布/IRQ 次序，不是一行替换。

### 2.5 设计依据与验收 ID

- 设计：`docs/design/v0.30.3/分册/F02_CPU调度与进程管理.md:29`（§8.1 D01）、`:68`（统一 CPU 调度与逻辑保护域）、`:74`（时间预算、准入与迁移：维护/IRQ/调度/恢复成本分别有账）、`:840/:874`（RT §5/§6）；`01_总体架构设计.md:116`（N1 唯一执行所有者/唯一记账权威）。
- 验收消费点（状态保持 NOT_RUN）：RF-T02、RF-T08、RF-T15；SEC-P05、SEC-P10、SEC-P11（WFI/WFE 陷入与归因语义）；RT-T09（IRQ 与任务分段计费）、RT-T13（计时未知）、RT-T26（重复迟到消息）、RT-T48（截止边界同刻竞争）。
- 纪律：不提 2ms 子额、不改记账类别、不降 sealed/capture 判据；宿主 mailbox 测试不能替代原生 WFI/SGI 时序证据（现有 host wake seam 只把 `signal_scheduler_event` 替换为原子计数）。

## 3 P0-B：启动媒体零后缀扫描 × Recovery 供给速率

### 3.1 证据

- **runtime-thread（19f6）**：停在 media step 1 之后、step 2 之前，60s 捕获截止（期限自 QEMU Popen 起算，含 QMP 握手）。未 sealed trace 可见前缀内：**600 笔已结算 Recovery grant，覆盖窗口 0…599**，Recovery CPU 总量 2,693,570,329ns、单次最大 6,048,531ns；media 前缀 593 笔结算、wall 0.614210112…59.907249024s、完整包含 592 个 100ms 窗口。全部 Recovery 行未超各自 8ms 配额与 wall deadline。最后 block observation 指向 sector 28,992（4KiB block 3,624）；**条件推断**含当前块尚有 474 块（1,941,504B）——单个 sector 不能识别重复扫描次数，该值不是实测吞吐或总剩余量。
  证据：`docs/implementation/f02-native-ci-diagnosis-20261215.md:55-71`。
- **b65 dynamic-sdk 360s 诊断**：独立 360s 诊断执行过，最终 FAIL、未到 Ready、FAULT5=Exhausted；完成 **1324 个 media 预算批次，实际累计 Recovery CPU 5,924,595,900ns（约 5.92s）**；`diagnostic_only=true`、`qualifies_for_standard_ci=false`，不替换标准 120s 失败。
  证据：`docs/implementation/evidence/f02-native-ci-diagnosis-20261215/b65-final/report.md:55`。
- **7bb6a02 r3（pre-Ready 单段越限，与 P0-A post-Ready 累计分别记录）**：checkpoint 上下文是 `scratch_blk::read_zero_batch` 的**每 256 字节零扫描切片**（调用入口，不是已证 2ms 热点）。最后一笔 Recovery quota 5,851,936ns，启动媒体 guard 3,500,000ns，继续执行门 2,351,936ns；checkpoint 已用 2,353,514ns（多 1,578ns）按既有规则结算，实际 paid CPU 2,376,737ns 未超 quota；window330 Recovery 已累计 4,524,801ns，容不下完整 8ms grant，`reserve_recovery` 等待下一 100ms 边界；等待内末段 gap 2,054,725ns 触发 Coordination fault，经 prepay→JOURNAL_REFUSED6→BLOCK_HANDOFF→media.finish 传播（串口 BLOCK_HANDOFF 先于 COORD 不表示故障发生在 handoff 之后）。
  证据：`docs/implementation/evidence/f02-dynamic-vm-native-20261215/r3-analysis/report.md:37-45`；`docs/implementation/f02-dynamic-vm-native-20261215.md` 本地原生停止位置节。

### 3.2 根因状态

已确认的机制：启动零后缀扫描的工作量按**每块/每传输切片计量**，Recovery 供给为**每 100ms 窗口补 8ms**（`RECOVERY_NS = CLASS_LIMITS[Class::Recovery] = 8,000,000`，`signed_resident.rs:159`、`role_budget_v0199.rs:18-19`），逐块结算耗尽当窗额度后即等下一边界；扫描推进速率因此被供给速率钳制，60s/120s 捕获内走不完。计费正确（393/600 笔 paid Recovery 均未超 quota/deadline）。**未确认**：扫描总工作量、重复扫描次数、等待内部热点（后者属 P0-C）。

### 3.3 方案 S2：批量化/重叠（不提额）

在原有 8ms/100ms Recovery 供给、原 quota/deadline 与 checkpoint/fault 传播语义内：把逐块逐传输的结算往返批量化，扫描与 I/O 在已准入额度内重叠，减少每块结算的固定开销与边界等待次数。不得提高 Recovery 额度、不得把扫描 gap 改记其他类别、不得延长捕获期限。行为与组合构建证据由 L2 产生；本登记不预支结果。

### 3.4 设计依据与验收 ID

- 设计：F02 `:74` 时间预算（恢复成本单独有账、预算耗尽先背压可选工作、关键恢复保持已准入进度）；F08 设备生命周期；F12 完成/恢复供给。
- 验收消费点：RF-T11（UNKNOWN 与专业终点）、RF-T14（驱动排空与有界批处理）、RF-T16/17；RT-T17（必要服务与父级供给）、RT-T27（设备超时与 UNKNOWN 保管）、RT-T43（跨周期保留容量与服务区间）；LA-T18（原生回归与资源/性能）。

## 4 P0-C：启动等待 phase4→phase1 归因不明

### 4.1 证据

- r3 WaitProbe v2（sequence794、count397、latest=max）：`phase4_timer_deasserted → phase1_irqs_masked` **wall 差仅 3,152ns，CPU 差 2,002,540ns**；下一段 phase1→phase2 wall 差 2,006,912ns。每个 phase 先取 wall 再取 CPU，**两数不同时采样**，不能把成对数字视为同一时间点，进而断言不可能的时钟行为或 PMU 错误。各相位 `IRQS[0]=0`；IRQ timing 最新 entry 晚于 fault 196,620,448ns，累计量不能归给故障 wait。
  证据：`docs/implementation/evidence/f02-dynamic-vm-native-20261215/r3-analysis/report.md:47-61`。
- 源码范围包括第一次 timer deassert 后的观测、IRQ unmask/mask、下一次时钟采样；没有足够证据指定某条指令（同上 `:59`）。
- 旁证（不同提交、分别记录）：`8b56105b` 默认 RT 三场景启动等待——periodic-on latest wait CPU 2,201,761ns（timer armed→WFI 返回 1,874,575 + WFI 返回→撤销 timer 208,190）、periodic-off 8,228,126ns；采样区间含周边指令与采样成本，无法分离 WFI/定时器/模拟器各自耗时。
  证据：`docs/implementation/f02-rt-startup-wait-20261215.md` 表。

### 4.2 根因状态与方案 S3

**归因不明，保持 UNKNOWN。** 现有非同时采样值不能代替等待内部执行归因证据。S3：设计与原 gap 对齐的等待内部逐段归因探针（调用 PC、pending 状态、采样次序显式标注），并由 L7 做**跨宿主对照**（固定同一源 tree/ELF，Darwin 本地 vs CI Linux 宿主），区分模拟器/宿主调度/真实内核工作。不得据此断言 PMU 错误、不得把 QEMU 观测外推实体。

### 4.3 设计依据与验收 ID

- 设计：F02 `:74` 节"CPU 计账以实际执行时间为准，墙钟等待、阻塞、Guest 被宿主抢占时间分别观测……缺证据标未知"；RT §5.2 三种时间分开（F09）。
- 验收消费点：RF-T15（观测干扰和丢失）；RT-T13（计时未知与 ACTIVE 合同）、RT-T36（观测容量与证据缺失）；LA-T18。

## 5 P1-A：元数据 512KiB 门

### 5.1 证据

KernelMetadata 固定上限 **524,288B**；实际用量取原 signed ELF 只读 `V0303_KERNEL_METADATA_REPORT`：

| 组合 | 实际 B | 超出 B | 停止位置 |
| --- | ---: | ---: | --- |
| jit-tombstone（19f6） | 557,082 | 32,794 | 业务打开前 RESIDENT_FAULT a=5（Exhausted） |
| runtime-fork-vm（19f6） | 566,850 | 42,562 | 同上 |
| dynamic-epoll（19f6/f684d18f 同 tree） | 564,765 | 40,477 | 同上（独立 run 49366992253） |
| dynamic-epoll（7bb6a02 修复后） | **509,693** | —（余量 14,595） | 生产 check_charges 通过；Guest 仍 FAIL（P0-C/P2 分别记录） |

证据：`docs/implementation/f02-native-ci-diagnosis-20261215.md:25-26`、`:76-90`；`docs/implementation/f02-dynamic-vm-metadata-20261215.md:11`、`:85-98`。

修复表示：`PageState` 72→48B、`Option<PageEntry<PageState>>` 80→56B、2,304 稀疏行 184,320→129,024B、第二责任旁表 224B；`(80−56)×2304−224 = 55,072B` 与真实聚合差值一致。全部 2,304 pending 责任、完整身份、独立引用与 UNKNOWN/重试保管保留；4 个 Rust 正例 + 3 个 mutant（compile=0/run=101）+ 5/27 既有矩阵通过；这些是宿主/构建证据，不是 Guest PASS。

### 5.2 根因与缺口

- **编译门缺口**：原 compile-time aggregate assert **仅覆盖 group-arena**（`f02-native-ci-diagnosis-20261215.md:90`），其他组合的过大镜像可以先构建、签名，直到启动 `check_charges` 才 Exhausted；host feature-disabled charge harness 不能替代完整 signed 组合的类型检查。
- **表示缺口**：jit-tombstone、runtime-fork-vm 仍超门；dynamic-epoll 的修复只适用于其 cfg（browser-runtime 且无 browser-image/native-fork-vm）。520-entry 间接 pending 表候选**未实施**：不能证明非 eager pending 始终 ≤8（`f02-native-ci-diagnosis-20261215.md:94-96`）。

### 5.3 方案 S4-a / S4-b

- **S4-a（L3）**：把同一 512KiB 聚合静态门扩展到全部签名组合的构建期检查，过大镜像构建期拒绝；不改 524,288B 上限。
- **S4-b（L4）**：将已验证的稀疏表示按各组合实际责任结构扩展（fork/arena/image 等），保留全部容量、完整身份、独立引用责任与保管语义；任何新表示须另给行为与组合构建证据。
- 关联浏览器 case（仅关联，不入四族计数）：BP-T17（JIT 写入/发布/退休）、BP-T22（VA/guard/预留与元数据预算）；BP-T 124 分母不变。

### 5.4 设计依据与验收 ID

- 设计：F03 元数据预算、F12 容量准入（增长须先预留元数据/完成/恢复空间）；F02 SEC-P 受保护对象容量。
- 验收消费点：RF-T04、RF-T10、RF-T16、RF-T17（WP05 候选）；LA-T06（mmap/COW/TLB）、LA-T11（资源耗尽）、LA-T18；RT-T22（预分配工作集与内存压力）。

## 6 P1-B：CPU0 职责集中 / 统一核池未落地

### 6.1 证据

`docs/implementation/f02-01-stopped-completion-supply-20261214.md`（基线 `5dc3cfa4…`，集成 `13cf6b11…`）：

- **F02-01 整体 OPEN**（`:6`）：`dispatch_with_completion_reserve` / `CompletionDispatch` / `confirm_dispatch_stopped` / `begin_completion` / `complete_completion` 等新接口**尚无原生调用者**；只支持 GENERAL-only CPU，同 CPU 存在任何已准入 RT 合同（即使尚未释放）返回 `Unsupported`。
- 容量约束（`:70-80`）：`S + P + C ≤ 90ms` 物理上限、`control_spent + C ≤ 70ms`；一个 90ms 根任务即占满承诺，新接口对该配置返回 None；未降根任务预算、未扩物理上限。
- 元数据 +5,640B（64 个 `Option<CompletionDebt>` + 槽位索引）；Scheduler 实测 71,408B / 声明上限 75,480B；512KiB 门与 BBM 合同不变（`:99`）。
- 验证边界（`:131`）：905 个 Rust 宿主测试 + 13 个 Python 方法通过；默认签名 catalog AArch64 release check 通过；**新接口 QEMU/实体运行 NOT_RUN**。
- §5 列出正常入口剩余工作（`:157-167`）：业务+角色+完成供给联合准入、resident Budget 执行区间交接（物理费用与 Coordination/Recovery 不重复）、根任务地址空间 owner 接实际执行 CPU、有限 worker step/停止证明/独立计量、原生 CPU0 与其他合格 CPU 及 1/2/4 CPU 验证。

### 6.2 根因与方案 S5

根因是设计已确认（统一核池、CPU0 引导后同等资格）而生产入口未接线：CPU0 仍集中承担角色/console/settlement/控制面工作，业务与完成供给没有进入统一调度账本的实际执行路径。S5（L5）按 F02-01 §5 做调度器侧接线；**不得把三份 90ms 承诺塞进一个 90ms CPU，不得把测试用 100µs 预留当作已批准部署 Profile**，不得仅改调度 mask 冒充供给协调。

### 6.3 设计依据与验收 ID

- 设计：`01_总体架构设计.md:31`（统一 CPU 池，CPU0 引导后同等）、`:116`（N1）；F02 `:68`（SAD-00 §4：CPU0 只可作平台引导编号，不具有授权身份）、`:29`（§8.1 反馈/验收：CPU0 及其他合格 CPU 均可运行业务）、`:639`（WP02）、SEC-P06（合格 CPU0 可运行普通业务）。
- 验收消费点：RF-T01/02/03/04/05/07/12/16；LA-T11/12/13（单核、多核、CPU0 与迁核）；SEC-P03/05/06；RT-T11（多核重复 owner 与重复结算）、RT-T17、RT-T29（作业边界迁移）、RT-T31（冷 OFF 新实时业务）。

## 7 P2：动态退场 CPU2 PANIC

### 7.1 证据

- **7bb6a02 CI**（run 49384996488、job 151996485715，checkout `2afb872d…`、tree `50949c33…` 与本地 r3 相同）：串口已到 BUSINESS_READY；首条 resident-fence 为 Coordination（1,997,617+3,617=2,001,234ns，超 1,234ns）；随后 CPU2/CPU1 loop_epoch 退出观测与 PANIC_STOP。**Linux 报告 state4/exit125/syscalls0，而 dynamic 仍 phase1/pending1 且 CPU2 RETIRED 未置位**，与源码发布顺序共同支持"动态退场完成核验未通过"；具体 guard 和现场操作数 **UNKNOWN**。fatal 冷块有 96 条显式入边，不能唯一指向邻近 cancel_queued；软件 stop 读取旧 ELR_EL1，ELR 映射到 WFI 后的指令不能当作 fatal 调用点。原串口 lost=1、corrupt=64。**时间顺序不证明 CPU0 fence 必然导致 CPU2 退场故障**；不能以 state4 或全 CPU stop ACK 宣称业务成功。
  证据：`docs/implementation/f02-dynamic-vm-native-20261215.md:113-134`。
- **既有串行退场修复（宿主边界）**：`docs/implementation/f02-dynamic-retirement-20261215.md`（基线 `05c09eae…`）：串行 Group 修改资源前先核对动态退出、原始退出码、FILE 排空、描述符、映射与在途引用，未兑现沿用 fail-stop；18 项宿主用例 + 4 个变异控制、组合回归 42 个 Python 方法（不重复相加）、三种 AArch64 配置 cargo check 通过；**未提供新 Guest 执行，串行强制退出后的独立付费恢复仍待接入，E02-01 未关闭**（`:39`）。
- 19f6 的 jit/runtime-continuation/runtime-fork 亦有 state4/exit125 记录，`125` 前因未建立（`f02-native-ci-diagnosis-20261215.md` 全部 11 项分类节）；b65 的 exit125 与 6d287 的 state4/exit125 分别保留，不互相替代。

### 7.2 方案 S6

L6：对 CI ELF 做符号化与 guard/操作数取证，收敛"动态退场完成核验未通过"的发布顺序缺陷；有界修复沿用既有串行核验/fail-stop 语义，接入独立付费恢复。UNKNOWN 保留到真实证据产生；不以文档或宿主测试关闭 E02-01。

### 7.3 设计依据与验收 ID

- 设计：F02 `:422`（§8.2 D02）、SEC-P 状态机 `* → EXITING → REAPABLE`（无确认保持 EXITING、隔离资源）、`REAPABLE → RETIRED`（generation++，旧 handle 不得指向新任务）；F12 完成保管。
- 验收消费点：RF-T04、RF-T11、RF-T16；LA-T03（fork/clone/exec/wait）、LA-T09（续执行/UNKNOWN）；SEC-P04（退出复用槽后旧代际拒绝）、SEC-P05（task_exit 交错无 UAF/无缺失完成）；RT-T58（停止与在途派发新生竞态）。

## 8 环境

| 事实 | 数值/状态 | 来源 |
| --- | --- | --- |
| MacData 曾 99% 满 | 经 tmp scratch 清理后恢复 | 父任务通报（L8 审计范围） |
| MacData 当前 | 195Gi 总 / 130Gi 已用 / **65Gi 可用（67%）** | 本 lane 2026-12-16 live `df -h`（只读） |
| VirtualHost | 541Gi 总 / 509Gi 已用 / 32Gi 可用，**95%** | 同上 live `df -h` |
| 缓存卷 CyxiaOS-v0303-Cache | 128Gi 总 / 18Gi 已用 / 32Gi 可用（37%） | 同上 live `df -h` |
| 缓存卷 du 超时 | 历史观察，本 lane 未复跑 du | 父任务通报 |

约束：构建/测试/快照/解压一律走外置路径（AGENTS.md）；`git cyx-run` 将 TMPDIR 指向 MacData tmp 并强制 target 不在系统盘。本 lane 已建 `/Volumes/CyxiaOS-v0303-Cache/lane-10/target` 软链供静态检查使用。环境取证与容量风险登记由 L8（`f02-env-storage-audit-20261216.md`）负责；环境不直接消费验收 case。

## 9 Lane → 工作包 → 验收 ID 映射

登记于 [refactoring-r1-map.json](refactoring-r1-map.json) `f02_bottleneck_lanes_20261216.lanes`。所列 ID 均为既有目录中的**消费点登记**，状态保持原 NOT_RUN/OPEN；登记时各 lane 分支均在基线 58448207，实施进展以各自后续提交与证据为准。

| Lane | 分支 | 角色 | 方案 | 工作包 | RF-T | LA-T | SEC-P | RT-T |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| L1 | work/f02-l1-settlement-wait | 实施中 | S1+S3 | WP01、WP07 | 02、08、15 | — | 05、10、11 | 09、13、26、48 |
| L2 | work/f02-l2-media-scan | 实施中 | S2 | WP08 | 11、14、16、17 | 18 | — | 17、27、43 |
| L3 | work/f02-l3-metadata-gate | 实施中 | S4-a | WP00、WP05、WP10（构建门） | 16、17 | 18 | — | — |
| L4 | work/f02-l4-metadata-sparse | 实施中 | S4-b | WP05 | 04、10、16、17 | 06、11 | — | 22 |
| L5 | work/f02-l5-cpu-supply | 实施中 | S5 | WP02（主）、WP06、WP07 | 01、02、03、04、05、07、12、16 | 11、12、13 | 03、05、06 | 11、17、29、31 |
| L6 | work/f02-l6-retirement | 实施中 | S6 | WP02（退场） | 04、11、16 | 03、09 | 04、05 | 58 |
| L7 | work/f02-l7-cross-host | 取证 | S3 | WP01、WP10 | 15 | 18 | — | 13、36 |
| L8 | work/f02-l8-env-audit | 取证（环境） | — | WP00 | — | — | — | — |
| L9 | work/f02-l9-rt-default | 取证 | — | WP01、WP07 | 02、03、15 | — | — | 04、12、31 |
| L10 | work/f02-l10-trace | 追溯登记 | — | WP00 | — | — | — | — |

说明：L8/L10 无直接验收 case 消费，空映射为显式登记而非遗漏；L4 另关联 BP-T17/BP-T22（124 分母独立）。各 lane 新证据目录所有权：L6=`f02-retirement-*`、L7=`f02-cross-host-20261216`、L8=`f02-env-storage-audit-20261216.md`、L9=`f02-rt-default-head-20261216`；既有 evidence 只读。

## 10 设计静态检查结果

按 `docs/design/v0.30.3/04_实施阶段与开放事项.md:296`（#verify）列出的四项检查，在 MacData 以 `git cyx-run` 前缀执行。**改动前基线与登记后各跑一次，结果一致**：

| 检查 | 基线（HEAD 58448207） | 登记后 | 说明 |
| --- | --- | --- | --- |
| `python3 -B tools/design_archive.py --check` | PASS | PASS | 521 files verified，SHA-256 `b6e60c21e4a07d820829abdb0a98fd5f05956789ff774f2573cba6fdcbb6a5fc` |
| `python3 -B tools/verify_v0303_consolidated.py --self-test` | FAIL：`browser profile snapshot` | FAIL：同一错误 | HEAD 既有漂移（见下）；validate 先失败，16 项负控该路径未执行 |
| `python3 -B tools/verify_v0303_sync.py --self-test` | checks_passed=false，同一错误 | 同左 | 全部变异负控按预期：sync 17 + integration 21 + 历史 browser 36 + 历史 LAC 13 + word-link 4，共 91 项 matched=true |
| `python3 -B tools/verify_linux_app_compatibility.py --self-test` | PASS | PASS | checks_passed=true；31 项自检 + 3 项 CLI 拒绝用例全部按预期 |

### 10.1 HEAD 既有漂移（非本 lane 引入，保留不修）

`verify_v0303_consolidated.py` 的 `check_sources` 要求设计快照 `docs/design/v0.30.3/verification/browser/profile_binding_candidates.json` 与 `ports/chromium/profile_binding_candidates.json` 逐字节相同。PR #362 的 `4ea55931`/`ca2fc673` 修改了后者，而设计快照最后修改停在 `e77c66a8`（设计整合提交）：

- 设计快照 SHA-256：`87fc4533f90fd44dc9b0fddc3ae7434a5bfa2428f141cfffef5085b210a31741`
- ports 当前 SHA-256：`b49591e443b7d27bec9e652f1bb31d84e0a7338774d1439d1494f686d1424b27`

修复需要重绑设计快照并同步 `sources.json`/manifest/SHA256SUMS，属设计所有者决策，超出 L10 文档 lane 权限；**本 lane 不修、不掩盖，失败原样保留**。

### 10.2 隔离诊断（仅内存，不写文件）

为证明本次登记不引入新失败，做了一次内存诊断：把设计侧 browser 快照字节在内存中替换为当前 ports 字节（不改任何文件），再跑完整 `validate()` + `self_test()`：

- 结果：PASS——20 文档、25 机器输入、784 本地链接、124 browser case、278 RT 义务、正式门保持 G0 REVIEW_PENDING / G1 NOT_READY / G2–G5 NOT_RUN；**16 项负控全部按预期拒绝**。
- 更新后的 live map（含 10 lane 登记）被校验器实际消费并通过 R1 目录检查（WP00–WP10、catalogs 路径不变）。
- 该诊断只用于归因隔离，不构成修复、不提升任何门。

### 10.3 --refresh 评估

**不需要。** 本次未修改 `docs/design/v0.30.3/` 内任何文件（设计侧 R1 快照为 `f7b84210…` 基线冻结件，SHA-256 `44816cc0…`，保持原字节）；manifest.json 与 SHA256SUMS.txt 无需重生成，未执行 `--refresh`。

## 11 证据索引与未尽事项

### 11.1 关键证据身份

| 证据 | 固定提交/运行 | 位置 |
| --- | --- | --- |
| 19f6 十一项原件分类 | `19f6e3cf…`，run 49366991981 | `docs/implementation/f02-native-ci-diagnosis-20261215.md` + `evidence/f02-native-ci-diagnosis-20261215/` |
| 末窗累计重放（8/8） | 同上 | `evidence/f02-native-ci-diagnosis-20261215/coordination/coordination-window-analysis.md` |
| b65 已结束 CI（含 360s 诊断） | `b65c4602…` | `evidence/f02-native-ci-diagnosis-20261215/b65-final/report.md` |
| r3 唯一实际 Guest 与 phase 表 | `7bb6a02d…`，ELF `d5e4ee6f…` | `evidence/f02-dynamic-vm-native-20261215/r3-analysis/report.md` |
| settlement 唤醒静态审核 | `df740b64…` | `evidence/f02-dynamic-vm-native-20261215/settlement-wakeup-review/settlement-wakeup-review.md` |
| dynamic-epoll 元数据修复 | `7bb6a02d…`（候选 `cc115d75…`） | `docs/implementation/f02-dynamic-vm-metadata-20261215.md` |
| F02-01 完成供给前置 | `5dc3cfa4…` → `13cf6b11…` | `docs/implementation/f02-01-stopped-completion-supply-20261214.md` |
| 串行退场保管修复 | `05c09eae…` | `docs/implementation/f02-dynamic-retirement-20261215.md` |
| 默认 RT 启动等待复核 | `8b56105b…` | `docs/implementation/f02-rt-startup-wait-20261215.md` |
| PR #362 缓解提交 | `4ea55931`、`ca2fc673`（HEAD `58448207`） | git 历史；当前源码 `signed_business.rs:64/110/144`、`signed_resident.rs:2512/3580-3618`、`smp.rs:516` |

### 11.2 未尽事项（不预支结论）

1. P0-A：空唤醒"可避免重复工作"的证明与最大 scope-0 段逐段归因（L1/L9）；S1 四点握手与负控的原生实现/验证未开始。
2. P0-B：扫描总工作量与重复次数未实测；S2 批量化/重叠的行为与组合证据待 L2。
3. P0-C：phase4→phase1 逐段归因与跨宿主对照待 L1/L7；在此之前保持 UNKNOWN。
4. P1-A：jit-tombstone/fork-vm 的全组合编译门（L3）与稀疏表示（L4）待实施；520-entry 候选仍被保管语义阻断。
5. P1-B：F02-01 原生调用者、1/2/4 CPU 与冷 OFF 原生验证 NOT_RUN（L5）。
6. P2：guard/操作数取证、独立付费恢复接入与 E02-01 关闭条件未满足（L6）。
7. 环境：L8 审计进行中；VirtualHost 95% 的容量风险需持续跟踪。
8. HEAD 既有 `browser profile snapshot` 漂移的重绑归属设计所有者/Chromium 绑定所有者，不在本 lane 处理。
9. 登记时各 lane 分支尚无自身提交；本报告与 JSON 登记不预支任何 lane 的实施结果。
