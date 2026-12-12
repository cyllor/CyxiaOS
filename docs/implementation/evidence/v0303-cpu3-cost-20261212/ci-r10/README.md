# R10 CI 原始证据与独立分析

本目录保留 **FAIL** 的准确输入身份和原始证据，不是 native PASS 或已修复声明。

## 身份

- Source commit：`3927876e09ddbd9978d0c17d94048b9ce8157c73`。
- Source tree：`76589121e1a837550ac3ae2cbdefe7007d80ec27`。
- Dynamic CI run：`48955209683`；Artifact ID：`16609471189`。
- 原始 artifact ZIP：`48175648` B；SHA-256：`523ae1dec3b442ea5243f59581b5ec9e2535653743c961b03f0b051113722869`。ZIP 本身未重复纳入。
- 精确 signed kernel：`trial/kernel.elf.gz`，原始 `3065696` B；SHA-256：`66892f03d84b6078edfc165835ad417ac7f95f53f92fffb0344c4833e63f1072`。
- Source manifest SHA-256：`32ae96b845713df379134f55f79c21da13b25778da4802b36e0982f35f04c7ea`。

## 两轮运行保持独立

`trial/guest/` 是标准 **120 秒**运行；`extended-diagnostic/` 是另外一次 **360 秒诊断启动**。它们使用同一精确 ELF，但不是同一轮运行的连续快照。两轮都保持 FAIL；extended 的 `diagnostic_only=true`、`qualifies_for_standard_ci=false`，不能替代标准 CI、不能把标准 FAIL 改写成 PASS。

标准快照的 CPU3 首停记录为空、仍处于 worker 定时等待路径；extended 捕获到 base actor `259/1` 的一次 dispatch CPU 成本 `2255015 ns` 超过 `2000000 ns` grant，Scheduler 返回 Budget，并进入整 worker 退休路径。不能把 extended 在约 `151.677 s` 的首故障倒推为标准运行在 120 秒内已经发生的事件。

`raw_error=5` 属于 `cyxia_prototype::domains::Error::Budget` 的枚举判别值，**不是 POSIX errno 5，也不是 FILE I/O 错误码**。失败 dispatch 的 actor 是基础业务 `259/1`，不是同核的 FILE owner `12/1`。

FILE WINDOWS 的 `invalid` 还包括身份、时间顺序、custody/归属检查等拒绝，**不等于 Budget failure 次数**。`last_finish` 是 tracker 最后接受的结算，不是最后一次成功 Scheduler settlement；128 行 prefix 中存在比它更晚的 `settled=true`。解读须同时阅读独立分析和原始记录。

保存的 EL0 PC 映射到基础业务 idle/Yield 循环，但 v1 首停记录没有 `Context.kind/returned.event`；同一续执行点的 IRQ 可以保留旧 SVC ESR。因此不单凭 PC/ESR 指定最后返回类型，不把整段 actual 解释成单条 svc 成本。

## 内容布局

- `trial/guest/`、`extended-diagnostic/`：原始 guest `*.bin`（含 serial.bin）、run、QMP、串口、CPU3 寄存器文本和 QEMU 来源/错误日志。
- `trial/`：准确 kernel、source-inputs、summary、signed Cargo build 消息、QEMU 来源收据。
- `extended-diagnostic-context.json.gz`：extended 的诊断范围和原标准运行身份。
- 根目录四份分析 gzip：独立首停 MD/JSON、CPU3_CHARGED_PATH、精确 kernel PC 反汇编。
- `analyses/`：runtime-thread 与 jit-tombstone 的独立首次失败报告、二者比较、非 dynamic 改动范围以及其他 CI 最终状态。两项 owner 用例保持原始 60 秒 FAIL，按各自 media 初始化阶段解释，不能归因为已运行的线程/JIT 业务错误。
- `manifest.json`：每一项原始/存储相对路径、大小、SHA-256、压缩方法、可逆校验和对应 artifact member。

没有复制 QEMU 可执行、seed/disposable/raw 磁盘、私钥、私有传输元数据，或两个 owner artifact 的 ZIP、ELF 和 trace。

## 字节保真与复核

本包包含 `80` 个源文件：`50` 个原样二进制、`30` 个确定性 gzip。源文件合计 `16317146` B；存储 payload 合计 `2406203` B（不含本 README 和 manifest）。gzip 使用 level 9、`mtime=0`、空原文件名；文本保留原始换行和全部字节，没有重新排版或改写。

所有 gzip 已逐项解压并与源字节比较；所有 raw bin 已逐项原样比较。所有直接来自 dynamic ZIP 的选中成员，也与已验证 SHA 的原 ZIP 内容逐字节比较。manifest 的 SHA 绑定的是完整文件内容；其他独立分析保持其源文件原始字节和来源路径。

可使用 `gzip -cd <文件.gz>` 读取文本或恢复准确 ELF；对恢复内容计算 SHA-256 应匹配 manifest 中的 `original_sha256`。复核只确认保存完整性，不提高任何运行结果的权威等级。
