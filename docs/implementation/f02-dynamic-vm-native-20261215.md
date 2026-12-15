# F02 后续：动态 VM 元数据修复与固定源码原生验证

## 结论

完整动态 epoll 的 KernelMetadata 超限已修复：实际 signed AArch64 ELF 从
**564,765 / 524,288 B** 降为 **509,693 / 524,288 B**。全部 **2,304** 个稀疏页面
责任条目保留，余量 **14,595 B**，原额度和准入规则不变。

完整构建、签名绑定、实际 ELF 准入、4项VM行为及3项有效负控通过。
GitHub 新鲜动态 epoll 流水线也实际执行并通过 `signed-metadata-charge`。
但本地唯一一次实际 Guest 在业务就绪前因 Coordination 超限停止；GitHub同源码tree
的Guest以 `PANIC_STOP` 停止。**动态epoll整体验证仍为FAIL，PR未合并，F02没有全部关闭。**

## 独立实现提交

| 提交 | 修复 |
| --- | --- |
| `cb881016acde450f1d2c25127b8a2a4a2e7511a4` | 已知control超额完成仍完整携带实际费用，防止后续滚窗丢失费用 |
| `6d287613342324a192ef80ec62c63546aea90de9` | stopped paired completion的半开窗口边界，保留真实完成时间 |
| `b65c460219cdc3845d19cc5f3068c8fdc91b52fc` | business/control边界一致性、全额超限、远端保管与真实RT截止时间 |
| `7bb6a02dc3f0a6786dc0f98390f8b216ce1aec20` | 动态VM完整责任表示压缩、相同静态额度检查、回归及实际ELF charge的CI接线 |

## 实际验证身份

| 对象 | 身份 |
| --- | --- |
| 本地构建/Guest source | `7bb6a02dc3f0a6786dc0f98390f8b216ce1aec20` |
| Source tree | `50949c336e5028a760a904cf381aa6db15aac9bd` |
| 本地组合signed ELF SHA-256 | `d5e4ee6ff52c497fec7b80d236b1df2a915431209ce224af5f22f1ebb50f90c2` |
| QEMU binary SHA-256 | `ae9a0e3dfd8fcb19de0f6c590c4ab35c286a59b4e1637dcb3c88514a54bc2823` |
| Feature | `v0303-dynamic-channel-trial`完整闭包，保留Cargo默认features |
| Control plane | `off`，与原动态epoll夹具一致 |

独立候选的ELF `7cb57e06…` 对应 `19f6 + metadata`；本地组合ELF `d5e4ee6f…`
另含三项调度修复，两份证据分别保留。后续文档提交不替代实际执行的source。

## 检查结果与范围

| 检查 | 结果 | 范围 |
| --- | --- | --- |
| 三项调度修复的prototype全量 | 918 passed，0 failed，0 ignored | b65c460宿主回归，不是原生时序证明 |
| 既有CI driver/聚合与拒绝路径 | 18 passed | 新接线所处编排路径；两工作流YAML也已解析 |
| 完整unsigned release | exit 0，52.907 s | 正确完整feature/cfg及未签roster |
| PUBLIC fixture生命周期签名 | exit 0 | 当前完整roster与原测试签名绑定 |
| 同一源码signed release | exit 0，63.845 s | 同roster、独立signed ELF和正确嵌入签名 |
| 最终VM行为与负控 | 4个Rust正例通过；3个mutant compile=0/run=101 | 2,304 pending、8组双责任、失败保管、重放、代次和完整PA；原host seams |
| signed ELF + 生产check_charges | PASS，509,693 / 524,288 B | 完整ELF与原512 KiB门，VM容量字段保持 |
| 本地实际Guest | FAIL，一次实际执行 | 越过metadata故障，后发生启动等待Coordination containment |

最后三个host检查在同一次unittest中为 **3个Python方法OK、无skip**。
包装方法、4个Rust正例与3个负控不能重复相加。构建、host和Guest前后完整
source-inputs匹配，`sources_unchanged=true`。

## 本地完整执行历史

| 记录 | 事实 | Guest次数 |
| --- | --- | ---: |
| setup-r1 | QEMU路径绑定拒绝；副本与已有source/build二进制哈希相同，改选原路径，未改校验或二进制 | 0 |
| build-r2 | signed构建和host回归通过；启动前发现历史seed gzip尚未展开，FileNotFoundError，capture目录为空 | 0 |
| capture-r3 | 原ZIP提取seed gzip，校验压缩/展开哈希、512 MiB全部字节及genesis；复用r2相同signed ELF，首次启动Guest | 1 |

r1/r2的FAIL原件未改写。标准观察期限仍为 **120秒**；driver在 **35.911秒**
因经过帧校验的SECURE_DEGRADED返回，没有重跑相同Guest寻求通过。

原夹具artifact为 `16797909666`；ZIP SHA-256为
`950e38932894ede4815168fd289cead243b36eb1465456bf89e0218bc787eb21`；
seed SHA-256为 `4164df46d22ff7f47575999d0cb724266bc2c243b2d2eb1945f251d04c4cd5a9`。
独立副本验证原签名、22项准备源码hash和完整genesis，再为当前构建重签lifecycle。
本地 `fresh_sdk_ci=false`、`production_acceptance=false`、`formal_verdict=false`。

## 本地原生停止位置

串口记录SMP/FrameMeta初始化、MEDIA_STEP 1–4、snapshot mount、volume及
BLOCK_HANDOFF；随后打印：

```text
V020_SIGNED_RESIDENT_COORD_OVERRUN a=2054725 b=33118877232 c=1
V020_STARTUP state=SECURE_DEGRADED reason=signed_roles_fenced command=status
```

没有BUSINESS_READY，Linux last_report全零，不能声称loader/main/epoll或退出回收
已执行。44个UART帧lost/corrupt/pending均为0，guest_execution与qemu_started为true，
qemu_exit为0；正常QEMU退出不等于验收通过。

启动等待探针第397次等待的CPU差为 **2,054,725 ns**，wall终点为
**33,118,877,232 ns**，与UART a/b及首个containment观测精确匹配。
这是业务启动前等待，不能套用旧八个post-Ready用例的累计轮询结论。
预算trace未封口，包含1,914条连续诊断记录。原Rust方法与独立Python逐行一致，
393笔paid Recovery均未超quota/deadline，仅末段Coordination超额。早窗检查为
315,643 + 2,054,725 = 2,370,368 ns；后窗完整记2,054,725 ns一次。两端均超2 ms。

实际fault先发生于RuntimeJournal::open零块扫描checkpoint后的refill等待。
prepay保存fault并返回Unknown，随后才输出JOURNAL_REFUSED和BLOCK_HANDOFF，
最终media.finish返回原fault。BLOCK_HANDOFF是故障收拢输出，不是成功移交证明。

最大可见CPU差在WaitProbe phase4→phase1。wall/CPU先后采样，尚不能定位具体
指令或归因PMU/runner错误；零扫描是进入checkpoint的上下文，不是已证热点。
没有依据重分类Recovery、增加额度或把post-Ready轮询当作该故障根因。
见[独立分析](evidence/f02-dynamic-vm-native-20261215/r3-analysis/report.md)。

## GitHub同源tree的独立结果

Native dynamic SDK run `49384996488`、dynamic-epoll job `151996485715` 的实际
checkout为 `2afb872dd71f0da60a74dc8610ec228433010600`，tree为
`50949c336e5028a760a904cf381aa6db15aac9bd`，与本地7bb6a02相同。

本次verify-sdk/runtime、prepare、unsigned/sign/signed构建均成功；新增
`signed-metadata-charge`实际COMPLETED/returncode 0，随后guest returncode 1：

```text
guest reported PANIC_STOP during before_linux_retirement
```

CI signed ELF SHA-256为
`9def3543a8644947fb5834eae9e918bb948a0bbd7eca61dbd87c79522641dd71`，
与本地组合ELF不同，不能用本地ELF冒充其符号或执行证据。CI原始summary、大整数、
charge及terminal记录分开保留，两次执行按各自输入、ELF和时序解释。

CI串口已到BUSINESS_READY；其首条resident-fence观测为Coordination，增量3,617 ns、
wall终点43,464,787,232 ns。随后才出现CPU2/CPU1的loop_epoch退出观测和PANIC_STOP。
因此不能把最终PANIC标记直接当作独立初始故障；实际CI ELF符号化和观测限制另附。
独立重放CI的2,305条可见记录后，末窗kernel Coordination实际为
1,997,617 + 3,617 = **2,001,234 ns**，超原2 ms门1,234 ns，crossed=false。
所有paid turn均不过额。时间顺序并不证明CPU0 fence必然导致CPU2的退场故障。
本地r3是pre-Ready单段2,054,725 ns，与此CI post-Ready累计费用分别记录。

实际CI ELF和128 B原始栈将CPU2的软件BUSINESS_FAULT限定到退场路径；该fatal冷块
有96条显式入边，不能唯一指向邻近cancel_queued。软件stop读取旧ELR_EL1，
ELR映射到WFI后的指令也不能当作fatal调用点。
Linux报告state4/exit125/syscalls0，而dynamic仍phase1/pending1且CPU2 RETIRED未置位，
与源码发布顺序共同支持“动态退场完成核验未通过”；具体guard和现场操作数仍UNKNOWN。
不能以state4或全CPU stop ACK宣称业务成功。

CI原串口统计lost=1、corrupt=64，虽然最终PANIC帧已验证，也不能用缺失普通文本
否定某个内核动作。见[CI独立复核](evidence/f02-dynamic-vm-native-20261215/ci-analysis/review.md)
和[CI账目重放](evidence/f02-dynamic-vm-native-20261215/ci-analysis/coordination-replay.md)。

## 该实现提交的最终CI状态

2026-12-15 04:43:40（Asia/Shanghai）快照，8项均已结束。
准确run/head/URL保存在 `evidence/f02-dynamic-vm-native-20261215/ci-7bb6a02.json`。

| Workflow | Run | 结果 |
| --- | ---: | --- |
| Development checks | 49384996420 | success |
| Chromium port foundation | 49384996213 | success |
| Chromium target SDK/runtime closure | 49384996310 | success |
| LAC security host checks | 49384996237 | success |
| Native dynamic SDK | 49384996488 | failure |
| Native owner executors | 49384996291 | failure |
| Default realtime integration/trial | 49384996473 | failure |
| Linux process native trial | 49384996197 | failure |

这是实现提交7bb6a02的完整结果，不能将成功子项替代失败的workflow或原生验收。
Foundation本次成功不等于已证明旧b65 UART超时由本次元数据代码修复；旧失败继续保留。

## 后续边界

实际CPU0协调与启动等待成本、动态退场完成核验、正常CPU0任务路径和统一拓扑，
以及其他原生失败仍需继续处理，本项没有关闭这些工作包。

独立只读审核显示，不能把运行期 `settlement_poll_needed()` 直接缩成当前
pending/occupied：worker仅发布PENDING+SEV，CPU0使用WFI，可能在空检查后错过
通知，直到更远的100 ms对齐边界才发现请求。RT完成时间取实际apply时刻，
因此也会改变时序。审核的10个源码文件已与发布提交逐字核对。

后续事件通知需先闭合发布、最后检查、IRQ接收与休眠握手，并保持mailbox一次apply、
APPLIED/COMPLETE保管及独立Recovery付费。该运行期问题不是本次pre-Ready等待超限
的既定根因，不能以移除运行期轮询代替当前故障分析。

## 原件

目录为 `evidence/f02-dynamic-vm-native-20261215/`。
`integration-evidence.zip` 保存187个原件：三阶段summary/driver、完整源码清单、
unsigned/signed ELF、lifecycle及签名夹具、原seed gzip、host源码/命令/日志、
Guest串口/QMP/观测和失败后的disposable disk。

ZIP SHA-256：`58afba03c22d7ae8042b40a7cedd0b1af64d9d221cb79ba24f84fd7f6b34191d`。
`archive.json` 记录逐文件大小和hash；全部压缩成员已解码复核。排除项仅为可重建的
host可执行文件、compiler cache、已有原gzip的seed raw和重复signed ELF，身份、
理由及等价副本路径明确列出。原始失败记录保持原状态。
