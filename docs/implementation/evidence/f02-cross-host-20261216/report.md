# F02 启动等待 2ms 跨宿主归因对照（L7，2026-12-16）

离线只读重放既有固定源码证据，对照两种失败签名的计量正确性，划定 phase4→phase1
异常的可归因边界，并用既有捕获量化宿主抖动的描述性代理。**未新跑 Guest、未重跑 CI、
未修改生产源码/预算/计费类别/判据。** 重放成功只证明失败记录内部一致，不是正式
native verifier PASS（全部 trace 未 sealed）。结论停在证据边界：不外推硬件 WCET，
不归因 PMU/runner 缺陷。

## 1. 结论摘要

1. **两种失败签名计费都已证正确，不可混用。**
   - 本地 r3（7bb6a02，pre-BUSINESS_READY）：单个跨窗 scope0 gap 实际 CPU
     **2,054,725 ns**，自身即超 kernel Coordination 2,000,000 ns 子额。早窗保守检查
     315,643 + 2,054,725 = **2,370,368 ns**（超 370,368）；晚窗 window331 完整记账一次
     **2,054,725 ns**（超 54,725）。UART `a=2054725 b=33118877232 c=1` 与末行、
     WaitProbe、resident-fence 观测四点精确匹配。
   - 同源 tree 的 Linux CI（dynamic-epoll，post-BUSINESS_READY）：末段增量仅
     **3,617 ns**（自身不超限），window434 前累计 **1,997,617 ns**，合计
     **2,001,234 ns**，超 **1,234 ns**，`crossed=false`。无 COORD_OVERRUN UART；
     CPU0 fence 在先，随后 CPU2 在动态退场核验路径 PANIC_STOP（具体 guard UNKNOWN）。
   - 19f6 八份 Linux CI post-Ready 样本：8/8 均在最后一段 scope0 gap 首次越限，
     超额 **2,059–16,754 ns**；末窗 scope0 **30–99 段、合计 1.40–1.65 ms、最大单段
     281–604 μs**，全部逐行复核一致。
2. **phase4→phase1 的 2,002,540 ns CPU / 3,152 ns wall 不能定位指令、不能归因 PMU。**
   每相位先取 wall 再取 CPU，两数非同时采样；两个差值不测量同一区间。WFI 本体
   （phase0→phase3）wall 103,358,032 ns 而 CPU 仅 5,937 ns，不烧 CPU，与 quiescent
   WFI 一致。可定位归因需要新探针（规格见 §5，供 L1 实现），本轮不改生产源码。
3. **跨宿主对照的证据边界：r3 是"本地非 CI 的 agent 沙箱执行"，不是已绑定的 Darwin
   捕获。** r3 原件执行路径为 `/opt/codex/runtimes/codex-primary-runtime` +
   `/workspace/scratch/20e588206383`，宿主 OS 未记录；本机 Mac 当前 qemu-exact 二进制
   （e5be7d6a…）与 r3 捕获 QEMU（ae9a0e3d…）不同。PR#362 提交 4ea55931 自述
   "Native testing still exposes intermittent startup and coordination overruns on
   the Darwin host"，属提交说明自述，本证据集中没有绑定该自述的捕获。
4. **宿主抖动只能给出描述性代理量化**（§6）：既有捕获均无宿主负载遥测，wall/CPU
   分歧无法区分为宿主去调度与 guest WFI 空闲；跨捕获 WFI 本体 CPU 差异存在源码
   tree/QEMU 构建/工作负载三重混杂，不能归因宿主。本轮不新跑 Guest（其他 lane
   并行构建会污染时序）。

## 2. 身份绑定（manifest.json 含全部 SHA-256）

| 捕获 | 源码 commit / tree | signed ELF SHA-256 | QEMU 二进制 SHA-256 | 执行环境 |
| --- | --- | --- | --- | --- |
| r3 本地 | 7bb6a02d… / 50949c33… | d5e4ee6f…（已从原件重算） | ae9a0e3d… | agent 沙箱 /workspace/scratch（宿主OS未记录） |
| CI dynamic-epoll | head 7bb6a02d…，checkout 2afb872d… / 同 tree 50949c33… | 9def3543…（已从原件重算） | 12ff6005… | GitHub Actions Linux runner（run 49384996488 / job 151996485715 / artifact 16806467362） |
| 19f6 八份 | 19f6e3cf… / ef119e62… | 八份各自绑定（见 manifest） | 同补丁源 CI 构建 | GitHub Actions Linux run 49366991981 |
| rt-startup-wait 三份 | 8b56105b… / 5a3314ac… | 三份各自绑定 | d80cd6a3… | agent 沙箱 /workspace/scratch |
| rt-meter 三份 | 70e44793… / d5e9d654… | 见原证据 | d80cd6a3… | agent 沙箱 /workspace/scratch |

r3 与 CI 的 input manifest 相同（4f897f62…），tree 相同，**signed ELF 不同**，不能用
本地 ELF 冒充 CI 符号或执行证据。全部 QEMU 均为 upstream f8ed8165 + 相同两个补丁
（cyxia-per-vcpu-pmu b92d2ce1…、cyxia-mttcg-cntpct 9c9afb39…），但二进制构建不同。
本机 Mac 当前 qemu-exact-20261106 二进制为 e5be7d6a…，与上述任何捕获二进制都不同；
Homebrew QEMU 为 391e2408…（见 .final-integration-report.md），亦不同。

计费源码绑定：`role_budget_v0199.rs`（6fd65a1b…）、`signed_budget_trace.rs`
（e1374dc2…）、`timer.rs`（a25c5099…）在 7bb6a02 与本树 HEAD（58448207，含 PR#362）
**逐字一致**（git show 哈希核验），即本重放所用规则也是当前 HEAD 的计费规则。
`signed_resident.rs`（等待路径）在 PR#362 已变更（522+/144−），属 L1 范围，不在本
重放绑定内。原方法重放器 `ledger-replay.rs` 在 r3 与 19f6 证据中字节相同
（07485f32…）。

## 3. 重放方法与结果

脚本 `tools/compare_f02_wait_attribution.py`（只读）直接读取证据 ZIP/JSON，逐成员核
SHA-256，用原 `account_coordination_gap` / `settle` 规则独立重算：actual = 本行 CPU
tick − 上行 CPU tick；scope0 对早/晚两端窗口保守检查整个 actual，只向 ending 窗口
记账一次；`ending_ns=max(end−1,start)` 半开区间；paid 行检查 quota/deadline/跨窗。
WaitProbe 用本树 `tools/verify_v0303_realtime_default.decode_startup_wait` 解码。

**129,958 项检查全部通过（0 失败）**，包括：

- r3：1,914 行连续非零前缀（1,521 scope0 + 393 paid Recovery），与保留全量 TSV
  逐行一致；末两窗明文 TSV 22 列逐字段一致；唯一 overrun 为末行 1913；paid 无
  overrun；diagnosis.json final_gap 全字段一致；UART 44 帧 lost/corrupt/pending 均零；
  fence 观测 used/ended/crossed = 2,054,725 / 33,118,877,232 / 1。
- CI7bb：2,305 行，与保留全量 TSV 逐行一致；末窗 117 行 24 列 TSV 逐字段一致；
  唯一 overrun 为末行 2304；末窗 100 个 scope0 合计 1,577,260 + 3 笔 paid kernel
  423,974 = 2,001,234；role Coordination 153,824 不计 kernel 子额；Recovery 955,701；
  全类合计 3,110,759（低于 8ms 类别与 70ms 总上限）；串口已 BUSINESS_READY、无
  COORD_OVERRUN、终态 PANIC_STOP；ELF 重算哈希一致。
- 19f6 八份：全前缀重放 + 末窗 13 列 TSV 逐字段一致；各模式 scope0/paid 分组
  count/sum/max/row_indices 与 JSON 逐项一致；末段 = UART a/b/c；唯一 overrun 行、
  paid 无 overrun/跨窗、1–3ms 墙钟描述桶（末窗）全部一致；WaitProbe latest 与
  budget trace 四点匹配（jit 的 latest 成功等待匹配行 2906，其余 7 份 fault=1 匹配
  末段）。
- rt-startup-wait 三份：WaitProbe 解码 + UART 帧校验，periodic-on/off 的 UART a/b
  与 latest CPU/end 精确吻合（2,201,761 / 8,228,126 ns）。
- 交叉验证：rt-meter 原 `replay.py` 独立运行复现原文档数值（periodic-on Recovery
  9,020,286；periodic-off 早窗 1,875,859 + 跨窗 934,289 = 上界 2,810,148；budget-off
  Recovery 18,834,243 ns）。

## 4. 两签名对照（同 tree 50949c33，两次不同执行）

| 项 | r3 本地（沙箱） | CI Linux（GitHub runner） |
| --- | --- | --- |
| 阶段 | pre-BUSINESS_READY（RuntimeJournal 零块扫描 checkpoint 后的 refill 等待） | post-BUSINESS_READY |
| 末段 actual CPU | **2,054,725 ns（单段自身超 2ms）** | **3,617 ns（单段不超限）** |
| 末段前 kernel 累计 | 早窗 315,643 ns | 1,997,617 ns |
| 越限方式 | 早窗上界 2,370,368（超 370,368）；晚窗 2,054,725（超 54,725） | 累计 2,001,234（超 **1,234**） |
| 跨窗 | 是（window330→331，只记一次） | 否 |
| 末段 wall | 105,419,280 ns（含 WFI 103.36ms） | 4,496 ns |
| 末段 wall/CPU 比 | ≈51.3 | ≈1.24 |
| UART | COORD_OVERRUN a=2054725 b=33118877232 c=1；44 帧零丢失 | 无 COORD_OVERRUN；BUSINESS_READY 后 PANIC_STOP；lost=1 corrupt=64（终帧已验证） |
| 终态 | SECURE_DEGRADED（signed_roles_fenced） | CPU0 fence → CPU2 退场核验 PANIC_STOP（guard UNKNOWN） |
| WaitProbe | latest==max，count 397，quiescent，相位齐全 | 该 artifact 保留件中无 WaitProbe |
| signed ELF | d5e4ee6f… | 9def3543… |

**计量正确性结论：两者都按原规则正确计费。** r3 的 UART `a` 是末段增量（来自
`Settlement.actual_ns`），不是早窗累计，也没有把 105.4ms 墙钟当 CPU；CI 的 `used`
同样是增量而非累计。不能把 r3 套进旧八例 post-Ready 累计说明，也不能把 CI 的
1,234ns 累计超额说成"3,617ns 单次超限"。两者原失败均保留，无改记 Recovery、增额
或改判依据。时间顺序不证明 CPU0 fence 必然导致 CPU2 PANIC。

### 19f6 八份末窗复核值（Linux CI，post-Ready）

| 模式 | 末窗 | scope0 段数 | scope0 合计 ns | 最大单段 ns | 末段(UART a) ns | 超额 ns |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| jit | 574 | 38 | 1,453,139 | 578,543 | 4,839 | 2,059 |
| provider | 425 | 63 | 1,589,331 | 462,709 | 34,321 | 9,463 |
| provider-dynamic | 348 | 63 | 1,652,720 | 385,352 | 40,628 | 5,575 |
| runtime-continuation | 230 | 69 | 1,587,923 | 281,030 | 43,896 | 7,315 |
| runtime-fork | 579 | 30 | 1,465,415 | 604,223 | 62,768 | 5,341 |
| runtime-parallel | 233 | 99 | 1,403,445 | 290,555 | 23,283 | 7,876 |
| runtime-arena | 236 | 72 | 1,585,197 | 319,475 | 34,252 | 5,433 |
| runtime-epoll | 410 | 70 | 1,570,694 | 460,583 | 34,562 | 16,754 |

## 5. phase4→phase1 归因边界与探针规格

r3 WaitProbe（sequence 794，count 397，latest==max，deadline 33,100,000,000 ns，
末采样晚 18,877,232 ns，各相位 timer IRQ 计数均 0）：

| 有序采样 | wall ns | CPU tick | Δwall ns | ΔCPU ns |
| --- | ---: | ---: | ---: | ---: |
| start | 33,013,457,952 | 1,513,340,837 | 0 | 0 |
| phase0_timer_armed | 33,013,490,800 | 1,513,373,607 | 32,848 | 32,770 |
| phase3_wfi_returned | 33,116,848,832 | 1,513,379,544 | 103,358,032 | 5,937 |
| phase4_timer_deasserted | 33,116,861,392 | 1,513,385,772 | 12,560 | 6,228 |
| phase1_irqs_masked | 33,116,864,544 | 1,515,388,312 | **3,152** | **2,002,540** |
| phase2_timer_disabled | 33,118,871,456 | 1,515,392,359 | 2,006,912 | 4,047 |
| end | 33,118,877,232 | 1,515,395,562 | 5,776 | 3,203 |

ΔCPU 合计 2,054,725、Δwall 合计 105,419,280，与末段 trace 精确一致。

**边界（基于既有非同时采样值）：**

- 每个相位**先取 wall、再取 CPU**，两个读数不是同一时刻。phase4→phase1 的
  3,152 ns 是两次 wall 读数之差，2,002,540 ns 是两次 CPU 读数之差，**二者不测量
  同一区间**。CPU 突发的真实发生区间未被 wall 紧致括号。
- 下一段 phase1→phase2 wall 2,006,912 ns 而 CPU 仅 4,047 ns，进一步说明 wall 与
  CPU 异步推进。因此**不能**把"2ms CPU / 3μs wall"当作同一时刻的物理矛盾，
  **不能**据此断言 PMU 错误或 runner 缺陷，**不能**指定某条指令。
- 源码范围仅知包括第一次 timer deassert 后的观测、IRQ unmask/mask、下一次时钟
  采样。零扫描循环是 checkpoint 的生产上下文，不是已证热点；回调总 CPU
  2,200,193 = 54,103 + 2,054,725 + 91,365 ns，主要异常在 wait 内。
- WFI 本体 wall 103.36ms / CPU 5,937 ns 不烧 CPU；等待超过 deadline 18.88ms 的
  迟到唤醒原因（宿主延迟 / guest 屏蔽 / 定时器模拟）同样不可从现有记录区分。

**可定位归因探针规格（供 L1 实现，本轮不改生产源码）：**

1. **成对同时采样**：每个相位点在 IRQ 屏蔽下背靠背读 CNTPCT 与 PMU，写入同一
   记录并带采样顺序标记；禁止把分立的 wall/CPU 字段当作同时刻值。
2. **PC 归因**：相位入口/出口记录 PC（标签地址或 ELR）；等待退出路径增设
   有界 `(wall, cpu, pc)` 三元组环形采样，覆盖 phase4→phase1 区间。
3. **宿主侧指令归因（可选）**：QEMU TCG 插件按 guest PC 统计执行指令数/TB 命中，
   经 QMP stop 与等待窗口对齐；属宿主诊断工具，不改 guest 计费。
4. **宿主负载记录**：捕获期间记录宿主负载与并行构建状态（见 §6 caveat）。
5. **不变量**：不改预算类别、2ms/8ms/70ms 限额与判据；trace 仍为未 sealed 诊断
   前缀；探针输出不得冒充正式 verifier PASS。

## 6. 宿主抖动量化（描述性代理，非归因）

**方法边界：既有捕获均无宿主负载遥测。scope0 gap 的 wall/CPU 分歧只能描述
"墙钟推进而 vCPU 未执行"，无法区分为宿主去调度与 guest WFI 空闲。** 以下全部
来自既有 trace 重放，未新跑 Guest。

### 6.1 scope0 wall/CPU 分歧（全可见前缀）

| 捕获 | scope0 段数 | ΣCPU ns | Σwall ns | idle-like（wall≥1ms 且 CPU≤100μs） | 最大单段 CPU ns |
| --- | ---: | ---: | ---: | --- | ---: |
| r3 本地 | 1,521 | 32,492,121 | 30,741,698,752 | 333 段 / wall 28.99s / CPU 10.09ms | 2,054,725（末段） |
| CI7bb | 1,849 | 31,364,102 | 40,650,071,888 | 461 段 / wall 40.43s / CPU 14.70ms | 324,972 |

r3 的可见前缀中约 94% 的 scope0 墙钟落在 idle-like 段（多为 WFI 等待），CPU 集中
在少数段；CI7bb 没有任何单段超 2ms，失败来自将满账目上的小增量累计。这与两签名
"单段 vs 累计"的区分一致，但**不能**据此量化宿主调度抖动本身。

### 6.2 WFI 本体 CPU 跨捕获对照（存在混杂，不可归因宿主）

| 捕获 | tree | QEMU 二进制 | timer_armed→wfi_return CPU ns | 同段 wall ns |
| --- | --- | --- | ---: | ---: |
| r3 | 7bb6a02 | ae9a0e3d… | **5,937** | 103,358,032 |
| rt-wait periodic-on | 8b56105 | d80cd6a3… | 1,874,575 | 116,065,536 |
| rt-wait periodic-off | 8b56105 | d80cd6a3… | 5,198,996 | 106,532,944 |
| rt-wait budget-off | 8b56105 | d80cd6a3… | 402,488 | 90,559,840 |
| rt-meter periodic-off（原文档值） | 70e44793 | d80cd6a3… | 934,289 | — |

同为"定时器编程后至 WFI 返回"括号，r3 几乎不耗 CPU，而 8b56105/70e44793 捕获耗
0.4–5.2ms CPU。**混杂因素：源码 tree 不同、QEMU 二进制构建不同（补丁源相同）、
工作负载不同**；采样区间含周边指令与采样成本。该差异不能归因宿主调度，也不能
反推 r3 的 PMU 行为异常。19f6 八份 latest 等待均非 quiescent（无 WFI 拆分），是
约 2ms deadline 的 settlement poll，不参与本对照。

### 6.3 唤醒迟到（不同等待类别，不可直接互比）

- r3：100ms 边界 refill 等待，末采样晚于 deadline **18,877,232 ns**。
- 19f6 八份 latest（约 2ms settlement poll）：wall 超出 deadline−start
  **45,440–320,944 ns**（jit 82,704 / provider 74,048 / provider-dynamic 66,928 /
  runtime-continuation 202,048 / runtime-fork 121,744 / runtime-parallel 45,440 /
  runtime-arena 320,944 / runtime-epoll 72,144）。

两者等待类别与 deadline 尺度不同；迟到原因（宿主/模拟/guest）均无逐 IRQ 历史
或宿主遥测支持归因。

### 6.4 宿主身份与自述的证据边界

- r3/rt-wait/rt-meter 捕获均在 agent 沙箱（`/workspace/scratch`、
  `/opt/codex/runtimes/codex-primary-runtime`）执行，**宿主 OS 未记录**。派发口径
  "本地 Darwin r3" 在 r3 原件中没有绑定证据；本机 Mac 当前 qemu-exact 二进制
  e5be7d6a… 与 r3 QEMU ae9a0e3d… 不同，r3 不是由当前 Mac 本机 QEMU 产生。
- PR#362 提交 4ea55931 说明自述："Native testing still exposes intermittent startup
  and coordination overruns on the Darwin host."；ca2fc673 自述："Ordinary cold boot
  and the default signed matrix still fail locally." 这是**提交说明自述**，本证据集
  没有绑定该自述的捕获/遥测，不能当作已量化的宿主抖动证据。
- **不新跑 Guest 的理由**：其他 lane 并行构建会污染时序；既有捕获未记录期间宿主
  负载。任何后续新捕获必须同时记录宿主负载并声明并行污染 caveat。

## 7. 交付与复现

- 只读脚本：`tools/compare_f02_wait_attribution.py`
  （SHA-256 5942babb579fd9295b08624221251d8b860d89b3ef0b868d439156f482494957）。
- 本目录：`report.md`（本件）、`summary.json`（脚本完整输出，
  SHA-256 7f548281e60d9847515c6ff13a06e3a589ab0f2b5a12dcd745e80b80219387b4）、
  `manifest.json`（源码/ELF/证据/工具 SHA-256 绑定）。
- 大输出（不入树）：`/Volumes/CyxiaOS-v0303-Cache/lane-7/replay-output/`
  （r3-replay-all.tsv 1,914 行、ci7bb-replay-all.tsv 2,305 行、8 份 19f6 末窗 TSV、
  summary.json）。

复现（仓库根目录，只读，不启动 Guest）：

```sh
python3 -B tools/compare_f02_wait_attribution.py
python3 -B tools/compare_f02_wait_attribution.py \
  --output-dir /Volumes/CyxiaOS-v0303-Cache/lane-7/replay-output --full-tsv
PYTHONPATH=tools:. python3 -B docs/implementation/evidence/f02-rt-meter-70e44793/replay.py
```

## 8. 未尽事项

1. phase4→phase1 指令级归因：需 §5 探针（L1 实现）+ 安静宿主下的新捕获；现有
   非同时采样值不能替代。
2. CI CPU2 动态退场完成核验的具体失败 guard 与现场操作数仍 UNKNOWN（共享 fatal
   块 96 条入边，不能唯一归因）。
3. 宿主负载遥测与受控重跑：需要记录期间宿主负载并排除并行 lane 污染后才能量化
   宿主调度抖动；本轮未做。
4. 19f6 提出的 `settlement_poll_needed()` 固定 2ms 唤醒是否产生可避免重复工作，
   仍为待证风险，未据此修改 polling。
5. "Darwin 本地间歇 overrun" 自述缺少绑定捕获；如需证实，应在 Mac 本机用已绑定
   补丁 QEMU 重新捕获并记录宿主负载。

## 9. 红线遵守

- 未改预算、计费类别、判据；未改任何 kernel/crates 生产源码（L1–L6 范围）。
- 未以 replay 成功冒充正式 native verifier PASS（全部 trace 未 sealed）。
- 未从 QEMU 外推硬件 WCET；未归因 PMU/runner 缺陷。
- 既有失败全部保留；既有证据目录（f02-dynamic-vm-native-*、f02-native-ci-diagnosis-*、
  f02-rt-*）只读，未写入；refactoring-r1-map.json 与 f02-rt-default-head-20261216 未触碰。
- 新增文件仅落本工作树（分支 work/f02-l7-cross-host），未 push。