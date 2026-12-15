# 7bb6a02：r3 唯一实际运行的启动 Coordination 故障

本次单个等待区间实际记得 **2,054,725 ns CPU**，单独超过既有 **2,000,000 ns kernel Coordination** 上限。完整可见 trace 的原方法 Rust 重放与独立 Python 重放逐行一致，现有计费正确。故障发生在 BUSINESS_READY 之前的 quiescent startup；不能套用旧八例 Ready 后小增量累计超额的说明。等待内部具体热点尚未定位，没有证据支持把此 gap 改记 Recovery、提高额度，或归因 PMU/runner 缺陷。

## 来源与执行次数

- 源码 `7bb6a02dc3f0a6786dc0f98390f8b216ce1aec20`，tree `50949c336e5028a760a904cf381aa6db15aac9bd`；相关 13 份源码全部与 r3 input manifest 匹配。
- Signed ELF SHA256 `d5e4ee6ff52c497fec7b80d236b1df2a915431209ce224af5f22f1ebb50f90c2`；输入 manifest `4f897f62b1707c8648f253c15f9e4e8efe0424f23b9cd8917c395310e1ac4442`；run JSON `e04d2baf56e726420f6b6fb2ac56cf5c9c6024b8c86a235482dc4e821ba78562`。
- r1 因 QEMU binary/source 路径不匹配被前置拒绝；r2 在 seed.raw 缺失时停止，两者 **没有启动 Guest**。r3 是这组固定源码的第一次实际 Guest；标准 capture 120 秒，命令在 35.911271 秒以 FAIL 结束。180 秒外层命令 watchdog 不改变 120 秒 capture。
- metadata **509,693 / 524,288 bytes**；未见 BUSINESS_READY，Linux report 全零。UART 44 帧、lost/corrupt/pending 均零。最终 `SECURE_DEGRADED`，无成功验收结论。

本分析没有运行 Guest、重跑 CI、修改生产代码或判据。证据来自已有 r3 原件；r1/r2 失败摘要和 r2 traceback 亦保留。

## 账目重建

`failure-cpu0-budget-trace.bin` SHA256 `52eb7ae12b1c28bcfbfe537b2b85d41e0b4fd6ae94ef5d50fe7a747471308c03`。header magic/version/count 仍为零，因此为 **未 sealed 的诊断前缀**。从已记录 origin 起有 1,914 条连续非零行：1,521 条 scope0 Coordination gap，393 条 paid Recovery；无洞，剩余行和结构尾部均零。全部可见行已重放，只有末行 1913 overrun；所有 paid Recovery 的 CPU quota、deadline 和跨窗检查均未失败。

累计实际 CPU 为 1,515,386,583 ns，其中 Recovery 1,482,894,462 ns，Coordination 32,492,121 ns。这是多窗口累计量，不能与单窗额度直接比较。重放不含 origin 前或最后故障行后的执行，也未重新授权观测到的 paid Turn。

| 最后 gap 的量 | 精确值 |
| --- | ---: |
| 起点 wall / CPU | 33,013,457,952 / 1,513,340,837 ns |
| 终点 wall / CPU | 33,118,877,232 / 1,515,395,562 ns |
| wall 跨度 | 105,419,280 ns |
| 实际 CPU 增量，亦为 UART a | **2,054,725 ns** |
| 起点 window330 已有 kernel Coordination | 315,643 ns |
| early 保守检查 | 315,643 + 2,054,725 = **2,370,368 ns** |
| later window331 既有 kernel Coordination | 0 ns |
| later 检查及实际 debit | **2,054,725 ns** |

`account_coordination_gap` 对跨窗 gap 在早、晚两端保守检查整个 actual，仅向最后触及的 window331 完整记账一次。早、晚两次 kernel 检查都超额，分别超 370,368 ns、54,725 ns；Coordination class 8ms 与全类 70ms 上限均未触及。UART `a` 来自 `Settlement.actual_ns`，不是早窗累计，也没有把整个 105.4ms 等待墙钟当作 CPU。

本次 Rust 使用既有原方法 replayer；所抽取账目方法、类型、常量、trace 布局和 CPU 换算源码在 19f6 与 r3 完全相同，逐一核 hash。`raw/source-binding.json` 记录源码和可执行文件 hash；原方法源码、独立 Python、全 1,914 行 TSV（gzip）、末两窗明文 TSV 均保留，输出字节完全一致。

## 为什么进入等待，原始责任如何保留

block observation v4 已冻结：READ，first_sector 1832，part0，outer_phase8 (`copy_before`)，checkpoint ordinal72，poll ordinal0，SecurityError6 (`Unknown`)。该阶段内部 checkpoint 对应 `scratch_blk::read_zero_batch` 的每 256 字节零扫描切片；这是调用入口，不是 2ms CPU 的既定热点。

最后一笔 Recovery quota 是 5,851,936 ns。启动媒体 guard 为 3,500,000 ns，因此继续执行门为 2,351,936 ns；checkpoint 观察已用 2,353,514 ns，多 1,578 ns，按既有规则结算，实际 paid CPU 2,376,737 ns，没有超 quota。window330 的 Recovery 已累计 4,524,801 ns，无法再纳入完整 8ms grant，于是 `reserve_recovery` 等待下一 100ms 边界。观测 stage_mask13 是 decision / settlement / full-refill-attempt，没有新 grant。

callback 从 CPU 1,513,286,734 到 1,515,486,927，共 2,200,193 ns，可精确分解为 **54,103 + 2,054,725 + 91,365 ns**。回调前上一小段工作仅 567 ns。主要异常区间在 wait 内，不能把回调总量全部归给零扫描。

故障链为：切片 checkpoint → `next_operation` 结算 → `reserve_recovery` → `idle_until` → `sample_gap` 返回 Coordination fault。`prepay` 保存该 fault 并返回 Unknown；`drive_metered` fence 并保留原八个请求及期限；`RuntimeJournal::open` 打印 JOURNAL_REFUSED6；`contain_terminal_block` 打印 BLOCK_HANDOFF；最后 `media.finish` 返回保存的 fault，才打印 COORD_OVERRUN。因此串口上 BLOCK_HANDOFF 先于 COORD，不表示计费故障发生在 handoff 之后。

## 等待内部可见程度

WaitProbe v2，sequence794，count397，max_at397，latest 与 max 相同；start/end/actual 与末条 trace、UART 和 resident-fence record 精确匹配。phase3/4 存在，证明是 quiescent 分支。deadline33,100,000,000 ns，末采样晚18,877,232 ns；各相位 `IRQS[0]` 均为0。

| 有序采样 | wall ns | CPU tick | 与前项 wall 差 | 与前项 CPU 差 |
| --- | ---: | ---: | ---: | ---: |
| start | 33,013,457,952 | 1,513,340,837 | 0 | 0 |
| phase0_timer_armed | 33,013,490,800 | 1,513,373,607 | 32,848 | 32,770 |
| phase3_wfi_returned | 33,116,848,832 | 1,513,379,544 | 103,358,032 | 5,937 |
| phase4_timer_deasserted | 33,116,861,392 | 1,513,385,772 | 12,560 | 6,228 |
| phase1_irqs_masked | 33,116,864,544 | 1,515,388,312 | 3,152 | 2,002,540 |
| phase2_timer_disabled | 33,118,871,456 | 1,515,392,359 | 2,006,912 | 4,047 |
| end | 33,118,877,232 | 1,515,395,562 | 5,776 | 3,203 |

最大 CPU 差是 phase4→phase1 的 2,002,540 ns。源码范围包括第一次 timer deassert 后的观测、IRQ unmask/mask、下一次时钟采样；没有足够证据指定某条指令。每个 phase 先取 wall、再取 CPU，两数不同时采样。这里 phase4→1 wall 差仅3,152 ns，下一 phase1→2 wall 差2,006,912 ns，正说明不能把成对数字视为同一时间点，进而断言不可能的时钟行为或 PMU 错误。

IRQ timing CPU0 最新 entry 是33,315,497,680 ns，晚于 fault196,620,448 ns；sequence324 对应162个记录，timer_samples162、SPI/lowerEL均0。最大 IRQ 时长是累计量，不能归给故障 wait；现有记录未提供逐 IRQ 历史。FILE owner budget / windows 都未初始化，亦不支持把它当作业务 FILE 结算或 Ready 后 polling 失败。

## 可下结论与边界

可以确认单个启动 wait gap、正确跨窗收费及其 fault 传播。**尚不能确认等待内部具体可修热点。** 零扫描循环是 checkpoint 的生产上下文，Ready 后 settlement poll 是另一条路径；当前证据不能将任何一个直接定为此 gap 的根因。没有对原失败择优、延期或改写为通过，也没有依据重分类收费或增额。

若另行决定继续定位，所缺的是与原 gap 对齐的等待内部执行 / 采样归因证据，尤其 phase4→phase1；那将是新证据工作，不能用本报告的现有非同时采样值代替。此报告停在原始证据支持的边界。

证据入口：`diagnosis.json`；全部保留件及 SHA256 见 `manifest.json`。旧19f6、b65报告 hash 已核对未改变。源码位置及 hash 见 `raw/source-binding.json`，无需复制新的内核镜像或巨大 ZIP。
