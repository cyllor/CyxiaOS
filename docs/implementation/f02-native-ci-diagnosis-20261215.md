# 19f6 原生 CI 原件诊断（2026-12-15）
证据导航：原始诊断清单见 [`diagnosis.json`](evidence/f02-native-ci-diagnosis-20261215/diagnosis.json)，94 个小型原件按清单路径无损保存在 [`raw.zip`](evidence/f02-native-ci-diagnosis-20261215/raw.zip)，打包校验见 [`archive.json`](evidence/f02-native-ci-diagnosis-20261215/archive.json)。下文的 `raw/` 路径指该归档内路径。

## 来源与结论范围

本报告固定在提交 `19f6e3cf796a0b695b6cd8a70cb3e7263f3f0b6a`、树
`ef119e627c0a26992b960f57162cdf3b680c50e3`，复核 Native owner executors
[run 49366991981](https://github.com/cyllor/CyxiaOS/actions/runs/49366991981) 的全部 11 个运行样本。
每份原始 ZIP 的大小和 SHA-256 均与 GitHub artifact digest 对齐；每份 summary 的提交、树、
source manifest hash，以及原 signed ELF 的 SHA-256 都已交叉核对。job/artifact ID、完整散列、
实际 feature/cfg、原 capture error 和小型证据路径保存在 `diagnosis.json`。

原结果仍全部为 **FAIL**，当前可辨识的停止位置为：**1 项 media 捕获超时、2 项启动
KernelMetadata 容量拒绝、8 项到达 BUSINESS_READY 后观察到 Coordination fence**。
这次只读复核没有执行 Guest、触发重跑或修改生产源码；后续修复提交不属于本报告的输入。

## 全部 11 项原件分类

KernelMetadata 固定上限为 **524,288 B**。下表的实际用量只取原 signed ELF 中只读
`V0303_KERNEL_METADATA_REPORT`，没有该符号的组合保持“未导出”。

| 模式 | BUSINESS_READY | KernelMetadata 实际 B | 已观察停止位置 |
| --- | --- | ---: | --- |
| runtime-thread | 未到达 | 未导出；不估算 | media：step 1 已完成，step 2 前触及 60 s 捕获截止 |
| jit-tombstone | 未到达 | 557,082 | 启动容量门拒绝；Exhausted；超出 32,794 B |
| runtime-fork-vm | 未到达 | 566,850 | 启动容量门拒绝；Exhausted；超出 42,562 B |
| jit | 已到达 | 未导出；不估算 | Coordination fence，末段 4,839 ns；捕获阶段 `stopped_uart_capture` |
| provider | 已到达 | 未导出；不估算 | Coordination fence，末段 34,321 ns；捕获阶段 `before_linux_retirement` |
| provider-dynamic | 已到达 | 未导出；不估算 | Coordination fence，末段 40,628 ns；捕获阶段 `before_linux_retirement` |
| runtime-continuation | 已到达 | 未导出；不估算 | Coordination fence，末段 43,896 ns；捕获阶段 `stopped_uart_capture` |
| runtime-fork | 已到达 | 未导出；不估算 | Coordination fence，末段 62,768 ns；捕获阶段 `stopped_uart_capture` |
| runtime-parallel | 已到达 | 340,186 | Coordination fence，末段 23,283 ns；捕获阶段 `before_linux_retirement` |
| runtime-arena | 已到达 | 512,323 | Coordination fence，末段 34,252 ns；捕获阶段 `before_linux_retirement` |
| runtime-epoll | 已到达 | 514,819 | Coordination fence，末段 34,562 ns；捕获阶段 `before_linux_retirement` |

**这里的阶段不是统一根因。** `COORD_OVERRUN a` 是最后一段 CPU 时间；这些微秒级值
不能直接与整个窗口的 2 ms 上限比较。原记录确认发生了 Coordination fence，尚不能从本表
推导其累计来源、最先失败的操作或 PMU 归因。BUSINESS_READY 也不能替代应用执行证据。

`jit`、`runtime-continuation`、`runtime-fork` 的最后 Linux report 已记录 `state=4`、
`exit_code=125`，随后捕获器在 `stopped_uart_capture` 发现降级。因此不能把统一的“未退休”
描述套到它们，也不能把该 report 当作应用成功。`125` 的前因在此仍未建立。

## runtime-thread：实测在 media，尚未进入业务

原串口最后为 `V020_W11_MEDIA_STEP a=1 b=1 c=1`。在该输入源码中，step 1 是
`identify_resident` 返回后才发出的报告；接下来调用 `recover_resident_for_layout`，step 2
尚未发出。Linux/native 应用报告均为零；没有 BUSINESS_READY，也没有 entry/exit 成功证据。

`native_owner_native_ci.py` 固定传入 60 s；`v0303_linux_process_fixture.py` 在 QEMU
`Popen` 后立即创建 deadline，包含 QMP 握手和整个启动，不从 guest-ready 重新计时。
失败后的有界快照不延长成功判定期限。

停止后读取的 trace **未封口**（magic/version/count 尚为 0），按该镜像的 22-word header、
8-word row 布局可读出连续 2,998 条完整记录。它是诊断前缀，不是预算验证 PASS：

| 可见区间 | 已结算 Recovery grant | 有 Recovery 结算的 100 ms 窗口 | Recovery CPU 总量 | 单次最大 |
| --- | ---: | --- | ---: | ---: |
| 全部可见前缀 | 600 | 0…599，共 600 个 | 2,693,570,329 ns | 6,048,531 ns |
| media 前 | 7 | 0…6，共 7 个 | 32,445,714 ns | 6,048,531 ns |
| media 可见前缀 | 593 | 7…599，共 593 个 | 2,661,124,615 ns | 4,543,387 ns |

全部这些 Recovery 行都未超过各自 8 ms 配额，也没有逾其 wall deadline。media 前缀的
wall 范围为 0.614210112…59.907249024 s；完整包含 592 个 100 ms 窗口。不能把 593 次
结算写成 593 个完整窗口，更不能写成每窗用满 8 ms。startup wait 记录累计 599 次，
最新一段 48,125 ns、已保留最大段 90,479 ns；该观察器只保留最新与最大样本。

最后 block observation 指向 sector 28,992，即 4 KiB block 3,624，part ordinal 3、
`acknowledge_after`。该次 Recovery 决策处已用 4,506,806 ns，结算为 4,511,351 ns。
它位于 journal 范围内。**条件推断**：若此刻就是 `[8,4098)` 的递增零后缀扫描，含当前块
尚有 474 块（1,941,504 B）。单个 sector 不能识别重复扫描次数，也不能量出全部启动
剩余工作；本报告不把这个条件值当作实测吞吐或总剩余量。

## 容量拒绝：原 signed 镜像已经足以判定

`jit-tombstone` 为 **557,082 B**（超 32,794 B），`runtime-fork-vm` 为 **566,850 B**
（超 42,562 B）。两者都在业务打开前记录 `RESIDENT_FAULT a=5`（`Error::Exhausted`）。
启动的 `check_charges` 包括同一 `kernel_metadata_charge()` 值，因此即使其他资源都合格，
这两个镜像也无法通过原 512 KiB 门。

独立工作流 [Native dynamic SDK run 49366992253](https://github.com/cyllor/CyxiaOS/actions/runs/49366992253)
中的 `dynamic-epoll` 也有同类、但不同组合的阻断：原 signed ELF 为 **564,765 B**，超
**40,477 B**，没有 BUSINESS_READY。它构建于合并测试提交
`f684d18fd1f6d7d39e19c8b167a5ae33f20ac3e9`，与本报告基线的 tree 完全相同，不能把它的
commit 写成 19f6。artifact 为 **16797909666**，详细散列和原只读数据保存在 manifest。

其完整收费已按源码表达式与 ELF/实际目标类型量数对齐：外层 85,320 B + owner 479,445 B。
主要 owner 项为 VM 273,024 B、native runtime 116,536 B、D02 24,608 B、dynamic runtime
32,544 B、FILE dynamic 20,011 B。完整分项在 `raw/dynamic-epoll/metadata-breakdown.json`。
原 compile-time aggregate assert 仅覆盖 `group-arena`；这不改变其他组合的 runtime 门，
却允许上述过大镜像先构建和签名。host 的 feature-disabled charge harness 不能替代完整
signed 组合的类型检查。

520-entry 间接 pending 表候选没有实施：已有 fault 可保留 reserved frame 后返回 Busy，
signal/恢复路径可能转向另一个 fault，尚不能证明非 eager pending 始终不超过 8。
已有 sparse key 压缩没有遗漏；dynamic-epoll 实际仍为 2,304 行、每行 80 B。任何新表示
都须保留全部容量、完整身份、独立引用责任及 UNKNOWN/重试保管，另行给出行为与组合构建证据。

## 证据保留及下一步边界

`raw/<mode>/serial.txt`、`report.bin` 和小型 observation 是原字节；`capture-record.json`
是原 run.json 的明确字段摘录，包含原文件 SHA-256；`linked-reports.json` 是原 signed ELF
的只读符号值，附 ELF SHA-256、VA、文件偏移和只读 PT_LOAD 检查。runtime-thread trace
采用无损 gzip 保存，同时记录压缩前后散列。巨型 ZIP、QEMU、磁盘和内核镜像不在此精简集合中。

后续验证应分别针对 media 供给、各组合 metadata、business 后 Coordination 和默认 realtime
控制就绪路径，使用发生改变的明确源版本。这里没有建立所有样本共有的 8 ms Recovery、
2 ms wait 或旧 entry-guard 根因，也没有足够证据认定计量器/runner 的 CPU 归因错误。

## 后续独立账目重放

对上述 8 份业务阶段失败的 15,718 条可见记录进一步使用原 ledger 方法重放，
已确认每份都在末段首次超过 kernel Coordination 的 2,000,000 ns 累计子额。
末段之后的累计值为 2,002,059–2,016,754 ns；原 UART `a` 只是最后增加的一段。
原 trace 未 sealed，这项重放不构成正式 native verifier PASS。
逐项贡献、原迹、完整方法与等待探针联系见
[`coordination-window-analysis.md`](evidence/f02-native-ci-diagnosis-20261215/coordination/coordination-window-analysis.md)。

6d287 和 b65c460 的后续 CI 结果单独保存在
[`f02-ci-followups-20261215.md`](f02-ci-followups-20261215.md)，不覆盖本报告的原始基线。
