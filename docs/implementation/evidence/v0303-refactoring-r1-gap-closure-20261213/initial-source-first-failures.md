# 三项固定源码 Guest 的启动首次失败复核

日期：2026-12-13（Asia/Shanghai）。只读诊断；没有修改源码、预算、阈值或判定器，没有重跑构建、测试或 Guest。

## 结论

三次运行均真正启动 QEMU，均在 Linux / 动态应用执行前进入 `SECURE_DEGRADED`，正式结果均为 **FAIL**。它们绑定同一源码提交 `31cfb9aeff675dcb30400105551a9ad4def25192` 和 source tree `996fc6cf5a8f4239e2ae3bc9f68a9b2f5e0b858e`，但使用各自 feature、输入和签名 ELF。

前两项是原 EL1 Coordination 跨窗口保守上界拒绝；第三项是原 Recovery 单 turn 的 CPU 实测超额。第三项不能归为 Coordination。三者均没有运行到本轮动态 FILE、Thread epoll 或原 runtime-epoll 业务判据，不能据此判这些业务通过或失效。

另外，原 SDK 签名 ELF 的 metadata为550,301字节，超过原524,288字节上限26,013字节。这是**独立的后续容量阻断**：本次运行首先触发启动预算拒绝，尚未到源码中之后的 `check_charges`，不能把此次启动失败归因为metadata。其他两个签名 ELF 的metadata均在原上限内。

## 原始证据身份

以下目录均在 `/workspace/scratch/2d452d904f50/validation/`：

| case / 目录 | feature | 签名 ELF SHA-256 | UART完整性 |
| --- | --- | --- | --- |
| `sdk-native-final` | `v0303-dynamic-runtime-trial` | `a820dacaafe951ec94ba0e2eec85b47ed40e7adced6d79142dbbb5e79f814bfe` | 23帧，lost/corrupt/pending均0 |
| `dynamic-epoll-final` | `v0303-dynamic-channel-trial` | `b1156cad1ec0962b3344186c92e980efd49442c22de118104cdb97271c8e0c4d` | 15帧，lost/corrupt/pending均0 |
| `runtime-epoll-final` | `v0303-native-ipc-trial` | `326b01c99aac1e0a56ee540f0357384d1b7e4375971f010e95f5010c069f808b` | 23帧，lost/corrupt/pending均0 |

每项读取了 `summary.json`、`guest/run.json`、`guest/serial.txt`、`guest/failure-cpu0-budget-trace.bin`、`guest/failure-startup-wait-trace.bin`、`guest/failure-block-budget-observation.bin` 和 IRQ timing。签名 ELF 的metadata直接按该文件的ELF symbol/PT_LOAD读取；没有使用后续重构后的编译值。

完整解码和来源摘要保存于同目录的 `startup-first-failure-decoded.json`。该文件记录各原始文件SHA-256、每项末尾账本行、wait阶段、原始block观察，以及11份所涉源码在该固定提交中的摘要与各 capture source-inputs 的一致性。全部11份源码在三项capture中均与固定提交吻合。

## 未封口 trace 的使用边界

三项 budget trace 的 magic/version/count头均为0，因而**不是 sealed budget acceptance evidence**；原 `verify_signed_trace` 不能接受它们。依据该固定源码的dense布局，22个u64头后是最多4096条8个u64行。停止Guest后的文件分别有532、34、321条连续非零行，随后行和对齐尾部为零。行内wall/CPU计数单调，wall采样括号在同一窗口，scope只出现0（Coordination gap）和5（Recovery），没有角色执行行。

本复核只按实际来源布局重建这个前缀，将每行CPU差值代回原 `Cpu0BudgetLedger` 规则。最后一行与独立UART/冻结fence观察或wait观察吻合。下文的“首个拒绝”指这些现有捕获中最早可定位的原预算拒绝，不把推导的行数当作已发布count，也不由未封口前缀授予完整账本验收。

## 1. SDK：跨窗 Coordination 上界首次超过2ms

| 项目 | 数值 |
| --- | ---: |
| 首次对应行（0起算） | 531 |
| gap起点 wall | 6,322,324,720 ns |
| gap终点 wall | 6,406,122,672 ns |
| gap CPU实测 | 1,024,227 ns |
| 窗口63此前EL1 Coordination debit | 1,112,613 ns |
| 原规则旧窗口保守上界 | **2,136,840 ns** |
| 原EL1 Coordination限额 | 2,000,000 ns |
| 超过上限 | 136,840 ns |
| 新窗口64 debit | 1,024,227 ns |

`account_coordination_gap` 对跨窗gap只在后一个窗口记一次实际CPU debit，同时在两个端点窗口都检查完整gap的保守上界。旧窗口63上界越限，所以设置 `ordinary_closed` 并返回 `overrun=true`。`Budget::sample_gap` 随后保存原观测行，生成 `Fault::Coordination`。UART的 `used=1024227 ended=6406122672 crossed=1` 与原始行完全一致。

这不是“单段1.024ms超过2ms”，也不是Recovery单turn超过8ms。窗口63此前Recovery总额7,960,620ns，末个Recovery grant使用4,178,696ns，未超过该grant的4,218,076ns；该grant也未超wall deadline。原规则允许保守拒绝，因此不能从2,136,840ns推断旧窗口内的真实分摊CPU必然超过2ms：没有边界CPU样本，不能知道这个跨窗gap的CPU在旧/新窗口如何分布。

### 等待与block观察的关系

wait trace发布序号238为偶数，count119；latest与maximum均是第119次等待，fault=1，起止wall/CPU与row531相同。该次等待目标是6,400,000,000ns。

| 原wait探针区间 | CPU差值 |
| --- | ---: |
| 结算起点→timer armed | 562,128 ns |
| armed→WFI返回 | 350,643 ns |
| WFI返回→timer deasserted | 104,936 ns |
| deasserted→IRQ mask恢复 | 1,934 ns |
| mask恢复→最终timer disable | 1,562 ns |
| 最终disable→gap settlement | 3,024 ns |
| 合计 | **1,024,227 ns** |

这些阶段包含函数、探针及其间执行，不能单独当作硬件指令成本。各阶段采到的 `IRQS[0]` 均为0。失败后捕获的全局IRQ累计记录已包含后续只读退化服务活动；不能用它的累计非零值反推本次等待存在IRQ风暴。

block观察冻结在READ sector4480、poll_before、QueueValidate、checkpoint281 / poll checkpoint9。源码中该marker之后的checkpoint位于used entry检查完成之后。前一个checkpoint返回到本次入口仅720ns；本次callback从CPU275,229,560到280,422,168，共5,192,608ns，期间穿过原Recovery结算、reserve/idle等待以及最终Coordination拒绝。callback结束采样又在拒绝之后。因此这5.192608ms不能记作 `queue_validate`、MMIO或这720ns队列工作本身的成本。

原调用链为：启动media staging / reopen零区校验 → `Disk::check_zero_blocks` → `scratch_blk::read_zero_batch` →原queue checkpoint → `RecoveryBatches::checkpoint_io/prepay/next_operation` → `reserve_recovery` → `Budget::idle_until` → `sample_gap`。`SecurityError::Unknown=6` 是原meter对已保存Fault的外层映射；`drive_metered`据此只做软件fence并保留原DMA/请求，随后reopen打印 `BOOT_RECONCILE_REFUSED`。最后 `media.finish()`取回保存的 `Fault::Coordination`，才打印fence原因。UART打印顺序不能把外层Unknown误认为更早的独立磁盘故障。

## 2. Dynamic epoll：同类Coordination拒绝，更早发生

row33是该34行前缀中首个对应拒绝。gap wall从641,587,680到711,556,256ns，CPU1,230,710ns。窗口6此前Coordination为1,161,257ns，因此旧窗上界为 **2,391,967ns**，超过2ms限额391,967ns；新窗7只记1,230,710ns。

该次wait目标700,000,000ns，count7、maximum ordinal7、fault1。六阶段CPU分别为23,463、717,640、363,592、2,092、1,430、122,493ns，总和1,230,710ns。阶段IRQS计数仍全0。

此case的block budget观察全零，UART没有block restart/reset、media step或reconcile记录。trace中media开始索引31，最后完成的Recovery row30为配置阶段4,457,742ns；之后在新的完整Recovery供给等待中拒绝。最窄结论是**启动media准入阶段的Recovery补给等待**，尚未进入本观察覆盖的drive_metered I/O。它不能与SDK的sector4480路径合并成“同一条磁盘操作坏了”。

## 3. 原runtime-epoll：单turn Recovery超8ms

row320是该321行前缀的首个对应拒绝：wall6,401,977,216→6,414,602,288ns，CPU **8,522,078ns**，原grant8,000,000ns，超522,078ns。它没有跨100ms窗口，wall终点也早于6,451,977,216ns deadline。UART的 `V020_SIGNED_RESIDENT_OVERRUN a=0 b=8522078 c=8000000` 与原行相符，actor0表示内核Recovery turn。

block观察冻结在READ sector5216、part0、begin_after、checkpoint2。last outer operation有效，故比SDK更窄地定位到第一个2KiB READ的 `device.begin` 同步区间：

| 区间 | CPU差值 |
| --- | ---: |
| 本grant开始→前一checkpoint返回 | 2,957,968 ns |
| 前一checkpoint返回→begin入口 | 2,364 ns |
| begin入口→begin返回 | **5,534,935 ns** |
| begin返回→下一checkpoint入口 | 2,885 ns |
| 下一checkpoint入口→原grant settlement | 23,926 ns |
| 本grant总额 | **8,522,078 ns** |

callback剩余78,467ns发生在该settlement之后，不能追加到原grant。前次checkpoint返回时该grant还有5,042,032ns；随后的begin本身已超过这部分余量。下一个checkpoint才识别拒绝。原 `MEDIA_OPERATION_MARGIN_NS` 为3,500,000ns；这一实测begin段超过该预留间隔。

源码中 `read_zero_batch` 调 `BatchedBlock::begin_recorded`，后者依次做capacity/status检查、构造16字节READ头、保存原请求start、`BatchQueue::enqueue_parts`。enqueue含旧完成检查、可能的flush、私有slot准备、DMA同步、记录token，以及条件满足时的自动发布。与现有 `drain_with_checkpoint/poll_with_checkpoint` 不同，begin/enqueue保持整个同步区间，没有内部checkpoint。观察证明的是这整个区间，不能继续归因于capacity读取、DMA同步、cache维护、queue scan或notify中的某一项。

## 4. 是否已有可定位缺陷或有界实现方向

### 已证实

- 两个Coordination case按原保守规则被正确拒绝；现有证据不显示漏计、错误时钟域或该ledger实现算术错误。
- runtime-epoll给出一个可定位的**未分段begin超过原预留间隔**的实际案例。它是下一步最窄的预算分段调查范围，仍没有证明某个内部子操作是唯一根因。
- 现有安全拒绝和DMA保留链符合源码的失败语义。`Unknown=6`、关闭普通准入或父进程尚未启动，均不是释放未知DMA结果的依据。

### 可考虑的有界工作（本次没有实施）

1. 在原 `BatchedBlock` / queue owner中给begin的完整capacity快照之间、私有准备边界接既有meter。可参照已有drain/poll的 `PollError::Checkpoint` 路径。不得在capacity高低半值之间分割；保留原请求start/deadline、token generation和保留对象；记录token必须先于任何可能的发布。拒绝不能重入已受理请求、自动reset或丢掉已发布/未知DMA义务。该候选应先用真实生产方法的行为RED验证中间拒绝和保管，再取得新的固定源码运行证据。
2. 对 `reserve_recovery -> idle_until` 的相邻两次 `sample_gap`、timer setup/return及观测写入做归因，是另一个明确的源接点；现有样本不能证明删除某次采样就能满足预算。也不能按wall比例把跨窗CPU分摊、只向新窗做限额检查，或把等待CPU改记Recovery来取得绿色结果。
3. 若考虑在真实等待前后增加有界计费边界，必须保留实际CPU样本和原账本、timer/IRQ职责。按SDK现有phase数值做纸面拆分，旧窗先前1,112,613 + setup562,128 + WFI区间350,643 = **2,025,384ns**，仍超过2ms，且新增采样本身也有成本。因此“把WFI拆成三段即可修复”并未被当前证据支持。

没有据现有trace证明一个同时解决三项失败的修改，也没有把重试、放宽原阈值、减少case或另换成功判定作为解决方案。

## 5. metadata独立阻断

直接从三份签名ELF的 `V0303_KERNEL_METADATA_REPORT` 读取到magic `0x4359584d45544131`、version1：

| case | compiled metadata | 原上限 | 结果 |
| --- | ---: | ---: | --- |
| SDK | 550,301 B | 524,288 B | 超26,013 B |
| dynamic epoll | 514,733 B | 524,288 B | 余9,555 B |
| runtime epoll | 513,699 B | 524,288 B | 余10,589 B |

`signed_resident::run` 的原 `check_charges(Row::KernelMetadata, …)` 位于media启动与policy获取之后。三个捕获都先在这些启动阶段拒绝，因此本表是同批签名ELF的独立静态容量结论，不是首次运行失败的归因。后续等价存储修复和新构建须另绑来源，保留这三份原失败记录。

## 其他解释边界

UART的FrameMeta数字是多batch总额。例如SDK的21,685,904ns恰好等于四个已结算Recovery turn之和6,009,531 + 6,004,760 + 6,026,388 + 3,645,225ns，各自低于8ms；不能把总额与单turn8ms直接比较成最早失败。

Linux report和本轮应用观察尚未初始化，trace没有角色scope，源码仍在业务派工之前。`guest_execution=true`只证实运行了该Guest；这次没有形成新增worker FILE/epoll流程或WP06三进程应用视图的target成功证据。未封口budget、第一拒绝观察和现有host通过记录均不改变正式FAIL，也不证明实体机器的时序。
