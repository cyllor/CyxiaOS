# 4058232e 三项真实 Guest：启动首拒绝复核

日期：2026-12-13（Asia/Shanghai）。只读复核；没有修改源码、预算、阈值、判定器或原捕获，没有重新构建、运行测试或运行 Guest。

## 结论

新提交 `4058232eac5fa1ec9660ffa50003a39c6cf2fde1` 的 runtime-epoll、SDK、dynamic-epoll 三项均真正启动 QEMU，正式结果均为 **FAIL**，并且均在 Linux 业务执行前进入 `SECURE_DEGRADED`。这三份新捕获中最早可定位的原预算拒绝全部是 **EL1 Coordination gap 的端点窗口上界越过原 2,000,000 ns 限额**；不是原 Recovery grant 的 CPU 超额。三个连续 trace 前缀此前均没有 Recovery 超额/跨窗/deadline 拒绝候选。

三项发生的位置不同：runtime-epoll 尚未进入块 I/O；SDK 已到启动零区扫描的 poll；dynamic-epoll 则真实执行到了新增 begin 容量快照门，并在该回调内的 Recovery 补给等待中拒绝。最后一项给出了新增 begin 门及拒绝后原请求保管的目标运行证据，但没有执行应用 worker FILE/epoll 判据。

旧提交 `31cfb9ae` 的三项 FAIL 与首因报告没有被覆盖。本文件及 `final-source-first-failures.json` 是独立的新来源记录。

## 1. 来源与捕获身份

三项绑定同一 source tree `6df52fb21516a647dc60c41217c2bd986b28e86b`。对每项重新核验了 `source-inputs.json` 的 SHA-256、`guest/run.json` 的 SHA-256、实际签名 ELF 与 summary/run 声明的一致性，以及 14 份本次分析涉及的源码在固定提交中的哈希。14 份源码在三项捕获中均与 `4058232e` 一致，包括原预算账本、signed resident、trace、timer、block/queue、scratch caller、观察 decoder、ELF reader 与 CDCF policy。

所有目录均位于 `/workspace/scratch/2d452d904f50/validation/`：

| case / 目录 | feature | 实际签名 ELF SHA-256 | UART |
| --- | --- | --- | --- |
| `runtime-epoll-metered-final` | `v0303-native-ipc-trial` | `b7ee60b851e2bc5e5d88146d6d6cf5678251c3da0ae2ee1017f665d5dc239fbc` | 15 帧；lost/corrupt/pending 均 0 |
| `sdk-native-metered-final` | `v0303-dynamic-runtime-trial` | `b9366169b202d587de50c66dd26974bd7a5b7d3bea9cbf03ac4e35b9cf3934a0` | 25 帧；lost/corrupt/pending 均 0 |
| `dynamic-epoll-metered-final` | `v0303-dynamic-channel-trial` | `baffeb1c983c8f8614d5ddb47620a81e0b96591d25ffbd5e22da3ca4318adc92` | 25 帧；lost/corrupt/pending 均 0 |

各项的 summary、run、输入 manifest、原始 budget/wait/block/IRQ、串口、Linux report 的绝对路径、大小及哈希，以及解码细节均保存在 `/workspace/scratch/2d452d904f50/validation/wait-adapter/final-source-first-failures.json`。

## 2. 首拒绝的原账本复算

原 `account_coordination_gap` 把实际 CPU debit 只记一次，记入最后触及的窗口，同时用完整 gap CPU 对两个端点窗口检查保守上界。此检查没有测得跨窗 CPU 在每个窗口中的实际分摊。

| 项目 | runtime-epoll | SDK | dynamic-epoll |
| --- | ---: | ---: | ---: |
| 连续非零 trace 行数 | 29 | 235 | 341 |
| 首拒绝行，0 起算 | 28 | 234 | 340 |
| gap 起点 wall，ns | 519,275,152 | 2,911,500,688 | 5,418,494,560 |
| gap 终点 wall，ns | 611,439,584 | 3,002,493,040 | 5,500,606,096 |
| 实际 gap CPU，ns | 3,530,958 | 2,273,367 | 1,010,205 |
| 端点窗口 | 5 → 6 | 29 → 30 | 54 → 55 |
| 原窗口此前 EL1 Coordination，ns | 193,053 | 152,545 | 1,030,911 |
| 原窗口保守上界，ns | **3,724,011** | **2,425,912** | **2,041,116** |
| 新窗口 debit / 上界，ns | **3,530,958** | **2,273,367** | 1,010,205 |
| 原窗口超出 2 ms，ns | 1,724,011 | 425,912 | 41,116 |
| 新窗口超出 2 ms，ns | 1,530,958 | 273,367 | 0 |

三个最后行的 used、ended、crossed 均与独立 UART 的 `V020_SIGNED_RESIDENT_COORD_OVERRUN` 一致，latest wait 的起止 wall/CPU 也逐项一致。runtime-epoll 与 SDK 的整个 gap CPU 本身已经超过 2 ms；dynamic-epoll 的单段小于 2 ms，但加上原窗口此前 debit 后越限。

UART 中的 FrameMeta CPU 是多 batch 总额：runtime-epoll 4 个 batch 合计 22,219,183 ns，SDK 5 个合计 25,322,210 ns，dynamic-epoll 4 个合计 21,908,097 ns。它们分别与对应 trace 区间的 Recovery 行之和一致，各单次 grant 都未超过 8 ms；不能把这些总额当成更早的一次 Recovery 超额。

这些 trace 的 magic/version/count 仍全 0，尚未封口。按绑定源码的 dense 布局，只重建 22 个 u64 header 后的连续非零行；三个前缀后面的行及对齐尾部都为零，wall/CPU 单调，采样括号在同一窗口，scope 只出现 0 和 5，actor/generation 为 0。**这是停止后的故障定位证据，不是可授予预算验收的 sealed trace。**

## 3. runtime-epoll：在首个 media Recovery 供给等待中拒绝

串口在 FrameMeta 总额和配置 Recovery 后，直接报告：

```text
V020_SIGNED_RESIDENT_RECOVERY a=1 b=1310994 c=8000000
V020_SIGNED_RESIDENT_COORD_OVERRUN a=3530958 b=611439584 c=1
V020_STARTUP state=SECURE_DEGRADED reason=signed_roles_fenced command=status
```

没有 block restart、media step 或 reconcile 拒绝行。block budget observation 全 0，Linux report 全 0。trace 的 media-start 索引为 26，从此之后只有三条 Coordination 行，尚无 media Recovery settlement；此前 row25 是配置阶段的 Recovery，使用 1,310,994 ns，低于 8,000,000 ns grant。

结合固定源码，最窄路径是 `begin_media` → `qualify_startup_packages` 的首次 `prepay_signature` → `reserve_recovery` → `idle_until`。配置工作已经在窗口 5 花费 Recovery，原逻辑等待下一个窗口再申请完整 grant；就在这次等待结算时拒绝。它早于新增 begin 的执行，不能用本次 runtime-epoll 结果衡量 begin 分段的效果。

## 4. SDK：启动零区扫描 poll 的回调内拒绝

SDK 的 block 观察已记录，冻结于：

- READ `first_sector=32832`，`part_ordinal=MAX`，`poll_before`。
- `driver_stage=32`，即原 block status 检查后的容量读取前门。
- `checkpoint_ordinal=19`，`poll_checkpoint_ordinal=2`。
- 上次 checkpoint 返回到本次入口 CPU 605,603 ns；本次 callback 区间 2,311,763 ns。

原 callback 先结算 Recovery row231：CPU 1,533,241 ns，原 grant 4,436,422 ns，未超额；窗口 29 至此总 Recovery 为 5,096,819 ns。随后两个普通 gap 共 8,872 ns，再进入等待到 3,000,000,000 ns 的原补给路径。等待自身使用 2,273,367 ns，触发上述 Coordination 拒绝。callback 尾部还有 20,231 ns，发生在原拒绝结算之后。

所以 callback 的 2,311,763 ns 包含原结算、补给等待与拒绝返回，不能归为 status 读取、设备 MMIO 或本次 poll 工作本身的独占成本。

串口首先打印的是外层 `BOOT_RECONCILE_REFUSED a=1 b=6 c=0`，之后才打印保管记录和原 Coordination 原因。`Unknown=6` 是原 `RecoveryBatches` 保存 Fault 后的服务错误映射；并非另一个更早的设备首因。UART 保留两条启动介质 READ：sector 32832、32836，slot 0、1，generation 169，未证明完成。这些是启动介质请求；应用 worker 尚未运行。

## 5. dynamic-epoll：新增 begin 门真实执行，拒绝保留前两条请求

此项 block 观察冻结在新增路径：READ `first_sector=3520`、`part_ordinal=2`、`begin_before`、stage 37（一次完整容量快照之后、重试或私有准备之前），`checkpoint_ordinal=15`、poll ordinal 0。

从上次回调返回到该门入口 CPU 为 1,602,377 ns；此次 callback 共 1,935,533 ns。原 Recovery row337 使用 5,289,817 ns / 8,000,000 ns，未超额。callback 内后续的补给等待使用 1,010,205 ns；窗口 54 已有 1,030,911 ns Coordination，因此上界 2,041,116 ns 超过原限额 41,116 ns。原窗口的 total/class 不是本次最窄触发条件。

stage 37 位于当前第三条 READ 的 DMA 私有准备之前。错误从 checkpoint 返回后，原 owner 进入 fence/保管路径。UART 只列出此前受理的两条 READ sector 3520、3524，slot 0、1，generation 296，未证明完成；第三条尚未建立新的 Private/token。该捕获与新增门的受理前拒绝契约一致。UART 不足以把这两条旧链进一步分类为 Private 或 Published，不作这种推断。

此项同样先打印外层 `BOOT_RECONCILE_REFUSED`，再打印原保管记录及 Coordination 根因。没有 reset 成功、ACK 或完成可以从预算拒绝本身推出。Linux report 仍全 0，因此动态 epoll guest 的 worker/FILE/ONESHOT/close oracle 没有执行。

## 6. 等待阶段与解释边界

wait trace 的 sequence 均为偶数。以下数值是原探针之间的 CPU 差值，包含探针及其间路径，不是单条 WFI、timer 或 IRQ 指令的成本：

| 探针区间，ns | runtime-epoll | SDK | dynamic-epoll |
| --- | ---: | ---: | ---: |
| start → armed | 9,154 | 6,909 | 592,070 |
| armed → WFI 返回 | 2,360,026 | 2,248,649 | 339,345 |
| WFI 返回 → timer deassert | 1,152,675 | 9,916 | 6,561 |
| deassert → mask 恢复后的探针 | 3,295 | 2,765 | 1,533 |
| mask → 最终 disable | 2,724 | 1,972 | 1,342 |
| 最终 disable → 原结算 | 3,084 | 3,156 | 69,354 |
| 总 CPU | **3,530,958** | **2,273,367** | **1,010,205** |

runtime-epoll latest 是第 6 次 wait，SDK 是第 52 次，二者亦为各自捕获中的 maximum。dynamic-epoll latest 是第 72 次、fault=1；maximum 却是第 50 次、CPU 1,018,667 ns、fault=0。预算取决于原窗口余额，不能把最大单段等待直接视作首拒绝。

latest 各探针记录的 `IRQS[0]` 都为 0。失败后捕获的全局 IRQ 累计值可能包括退化后的只读服务活动，不能反推首拒绝阶段出现 IRQ 风暴。现有探针不能把成本进一步唯一归于设备、宿主调度、PMU 后端或某条 timer 指令，也不支持按 wall 时间比例重新分配跨窗 CPU。

## 7. 新签名 ELF 的 metadata 独立结果

直接读取各签名 ELF 中映射 PT_LOAD 的 `V0303_KERNEL_METADATA_REPORT`，magic/version 均正确：

| case | metadata，B | 原上限，B | 余量，B |
| --- | ---: | ---: | ---: |
| runtime-epoll | 513,699 | 524,288 | 10,589 |
| SDK | 484,765 | 524,288 | 39,523 |
| dynamic-epoll | 514,733 | 524,288 | 9,555 |

旧 SDK ELF 的 550,301 B 超额在这份新 SDK ELF 上已不再存在。三次运行中的 metadata `check_charges` 仍位于本次首拒绝之后，尚未执行；本表是独立的签名构建容量结果，不能替代运行验收或成为本次启动失败的归因。

## 8. 与上一批结果的关系

原 `31cfb9ae` 的 `startup-first-failure-review.md` / `startup-first-failure-decoded.json` 保持原样：旧 runtime-epoll 确实在 READ begin 的未分段区间之后产生 Recovery 超额；本次新 runtime-epoll 更早被 Coordination 拦住。新 dynamic-epoll 真实进入新增 begin 门，并按原预算拒绝；这证明门有接线和保管行为，不证明启动性能已达标。新 SDK、dynamic-epoll 已进入块 I/O，也不能据单次前进位置判断稳定性能改善。

本次没有发现需要改写账本算术的证据。原三份失败与新三份失败均应保留，新的 host 通过、metadata 余量及目标 begin 门覆盖分别记录其证据层级。WP03/WP06 的应用 target 通过状态仍不能由这些启动前捕获补齐。
