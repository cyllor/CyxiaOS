# 7bb dynamic-epoll CI 只读复核

## 结论

新增 signed-metadata-charge 已真实执行并通过，没有 skip。CI 的完整动态 epoll 路径已经经过 SDK/runtime 验证、fixture prepare、unsigned build、PUBLIC lifecycle 签名和 signed build，并实际进入 Guest。它在 BUSINESS_READY 之后出现 CPU0 协调账目超限，后续 CPU2 在退场路径触发 PANIC_STOP。该 CI 仍为失败，不能将元数据准入通过提升为动态业务、浏览器或生产验收通过。

本地 r3 与 CI 是同一源码 tree/manifest 下的两次不同执行；二者阶段、最后触发增量及签名 ELF 都不同。本地 r3 是启动 RuntimeJournal 零块扫描期间的 pre-BUSINESS_READY 协调超限，CI 则已 post-BUSINESS_READY。

## 身份及范围

| 项 | 值 |
|---|---|
| 仓库 | cyllor/CyxiaOS |
| workflow / run | Native dynamic SDK / 49384996488 |
| job | native-cases (dynamic-epoll) / 151996485715 |
| head | 7bb6a02dc3f0a6786dc0f98390f8b216ce1aec20 |
| 实际 checkout merge | 2afb872dd71f0da60a74dc8610ec228433010600 |
| tree | 50949c336e5028a760a904cf381aa6db15aac9bd |
| source manifest SHA-256 | 4f897f62b1707c8648f253c15f9e4e8efe0424f23b9cd8917c395310e1ac4442 |
| artifact | 16806467362 |
| artifact reported digest | sha256:958f1697502608078a087814574ea27108656ec0f1aeefc6f801a58edd759a30 |
| 精确 CI signed ELF SHA-256 | 9def3543a8644947fb5834eae9e918bb948a0bbd7eca61dbd87c79522641dd71 |

只读采集原始已结束 CI。未修改生产源码、未编译内核、未运行新 Guest、未重跑 CI、未调整限额。connector 远端物化 ZIP 后，本地只读取指定成员：严格 HTTP 206、精确 Content-Range、ZIP CRC 校验。累计读取 1,594,050 B，小于 2 MiB；没有在本地下载整份 46,209,942 B artifact。完整 archive digest 只保留 GitHub metadata，未重新计算。

## 新元数据 gate 的实际结果

`signed-metadata-charge` 命令返回 0；Python unittest 原始输出为 1 test OK；内部实际启动 charge 回归为 1 passed、0 failed、0 ignored。receipt 的 ELF SHA 与原始 Guest kernel 身份、提取 ELF 的重新计算 SHA 三者一致。

- KernelMetadata：**509,693 / 524,288 B**，余量 **14,595 B**。
- VM report：版本 5、2304 sparse rows、sparse 129,024 B，即每行 56 B；pool 固定部分 87,200 B，continuation 1,728 B。
- 此处是使用完整真实 AArch64 signed ELF 报告的宿主准入检查；随后的 Guest 另有执行记录。它不是只把模块列入 host 列表、也不是环境缺省导致的跳过。
- `verify-sdk`、`verify-runtime`、`prepare`、`unsigned-build`、`sign-lifecycle`、`signed-build`、`signed-metadata-charge` 均 COMPLETED/0；Guest 为 COMPLETED/1，原 120 秒 oracle 未改。

原件：`raw/epoll/signed-metadata-charge.log`、`raw/epoll/metadata-charge/signed-charge-run.log`、`raw/epoll/metadata-charge/signed-charge-receipt.json`。

## 实际 Guest 阶段及最后报告

原串口顺序：`V020_SIGNED_BUSINESS_READY a=1 b=14 c=0` → `CYXIA_CONTROL_PLANE a=0 b=0 c=1` → `V020_SIGNED_RESIDENT_BOOT a=1 b=8 c=0` → `PANIC_STOP g=1 o=2 a=f u=0`。这明确是 BUSINESS_READY 之后。fixture 的 `before_linux_retirement` 是 oracle 等待阶段名称，不能误读为未到 BUSINESS_READY。

最终 96 B `report.bin` 与 `run.json.last_report` 逐字段一致：state=4、task_id=258、generation=1、exit_code=125、syscalls=0、faults=0、pending_resumes=0、vm_live_pages=0、reservations=0、request_id=0。此前 `report-latest.bin` 为 state=1、exit_code=u64::MAX。state=4 只说明 Linux 报告的保护退场发布点已经到达；exit125 是保守关闭，零 syscall/fault/request 不建立实际 EL0 动态业务执行成功。

动态报告仍 phase=1、pending=1、read_calls=0、map_calls=0、first_pc/loader_entry/app_entry=0。原 driver 总结仍 `status=FAIL`、`native_ready=false`、`production_acceptance=false`、`browser_execution=NOT_RUN`。终态 UART 已验证，但整体串口传输统计有 lost=1、corrupt=64；不把未出现的普通文本当作不存在该内核动作的证明。

## 初始 CPU0 协调账目与停退次序

`coordination-replay.json` 是 sibling 独立使用原源码 Rust 与 Python 对同一原始 trace 的复核。2305 行为连续但未 sealed 的诊断前缀；两种回放逐行及输出一致。唯一 overrun 是最后一行 2304。

window434：100 个普通 gap 共 1,577,260 ns，3 笔 paid kernel Coordination 共 423,974 ns；两者合计 **2,001,234 ns**，超过原 **2,000,000 ns** 上限 **1,234 ns**。末次增量仅 **3,617 ns**，其前累计已为 **1,997,617 ns**，且 `crossed=false`。这不是“3617ns 单次超限”。role Coordination 153,824 ns 与 Recovery 955,701 ns 不应混入这个 kernel Coordination 小计。

| 观测 | native monotonic ns |
|---|---:|
| CPU0 coordination fence | 43,464,787,232 |
| CPU3 loop_epoch 观察 CLOSED | 43,465,301,200 |
| CPU2 loop_epoch 观察 CLOSED | 43,465,809,328 |
| CPU1 loop_epoch 观察 CLOSED | 43,465,942,240 |
| Group 退场首条观测开始 | 43,466,808,448 |
| Runtime/VM 退场完成观测结束 | 43,473,702,496 |
| CPU2 stop coordinator 开始 | 43,474,227,328 |
| 全部 stop ACK 完成 | 43,474,679,920 |

源码 `signed_resident::fence` 先发布 fence observation，然后 `signed_business::close` 将 EPOCH 置 CLOSED；worker 的 loop_epoch 不匹配路径记录后进入 retire。记录与这条停退顺序一致。它证明 CPU0 fence 在先，不能仅凭最终 PANIC 标记把 CPU2 当作独立的最初故障；也不能据此推导某个动态退场 guard 的失败原因。

## 精确 ELF 与 CPU2 停机位置

本次只用 SHA 为 `9def3543a8644947fb5834eae9e918bb948a0bbd7eca61dbd87c79522641dd71` 的 CI 实际 ELF。它有符号表而无 DWARF 行号；本地 r3 的 d5e4ee6… ELF 未用于符号化。

- reason=1396834305=`0x53420001`，对应 `signed_business::BUSINESS_FAULT`；kind16 对应 `vectors.S::SOFTWARE_STOP_KIND`。
- ELR `0xffffffc0404f6384` 映射 `signed_business::worker+0x29e0`，实际指令是 WFI 后的 `msr DAIFSet,#2`。软件 stop trampoline 读取既有 ELR_EL1/ESR_EL1/FAR_EL1，而不把 ELR 改为软件调用点，所以不能把该 ELR 当 fatal 的源行。
- 128 B 原始栈不是完整 backtrace。exact ELF 验证 `fatal` 与 `stop_failed` 各保存一次 LR；栈 +0 是 `0xffffffc04052d664`（fatal 调用 stop_failed 的返回地址，恰与下一 report 符号起点重合），栈 +16 是 `0xffffffc0404f2a70`，对应 retire 内 `0xffffffc0404f2a6c` 的 fatal 调用后继。
- `0xffffffc0404f2a64` 是优化合并的共享 fatal 块；静态检出 96 条显式入边。不能凭邻近 D02 cancel_queued 指令就唯一归因到 cancel_queued。

末态可以进一步限定发布边界：`Group::finish_linux_retirement` 先调用 LinuxProcess::finish_retirement 发布 state4，随后立即调用 `dynamic_finish_retirement`。exact ELF 在 `0xffffffc0404f3568` 发布 Linux state4，之后检查 dynamic stage=9、pending、tokens、mappings、reservations、FILE 与 descriptor/custody 余额；这些检查失败都可进入共享 fatal 块。只有全部通过才在 `0xffffffc0404f37d8` 发布 dynamic phase4/255，再发布 CPU2 RETIRED bit。实际 Linux state4、dynamic phase1/pending1、retired_mask=2，以及共享 retire fatal 调用共同支持“CPU2 未通过动态退场完成核验”这一定位。

**具体失败 guard、其现场操作数及为何未满足，仍为 UNKNOWN。** 不能把该推断提升为某一行的完整因果诊断，也不能以原始栈中未解释的数据补造调用链。

stop owner_token=259，owner CPU2，expected_mask=confirmed_mask=15，unknown_mask=0、result=1。全 mask ACK 是终端停止协调完成证据，不是业务验收成功。

## 已核对源码与原件

`reviewed-source-binding.json` 的 9 个相关源码文件均逐字匹配 7bb 提交；CI checkout merge 的 tree 与该提交相同。`review.json` 保留机器可读结论、命令、精确身份、限制和时间线。符号化证据为 `symbolized-disassembly.txt`、`stop-trampoline-disassembly.txt`、`retire-disassembly.txt`、`fatal-block-incoming.txt`。

原始成员及其 SHA/CRC 在三个 Range manifest；CPU0 账目证据详见 `coordination-replay.json` 与配套 MD/TSV/gzip。任何正式验收状态均未改变。
