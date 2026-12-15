# F02 startup 回调计量的有界定位

本项增加诊断分段，尚未修复 startup 超限；不得据此宣布原生功能通过。
保留 8ms Recovery、2ms Coordination、原输入 profile 和原每核 CPU 计费。

## 已保留的失败与范围

原 F05 与 F06 分别有 9,001,446ns、9,573,582ns 的 Recovery 超限。其 block
callback 内部分别占 7,334,452ns、7,489,173ns；相邻驱动工作仅 5,524ns、12,456ns。
F06 另一轮的 17,073,175ns 超限则发生在 begin 的最后 checkpoint 后：该段为
15,434,613ns，callback 只有 16,296ns。两种位置不能合并为一个已证实根因。

固定源码 851cfcf 的后续 futex Guest 已经过 startup，CPU2 在 enter_tracked 的
共用 fatal 尾部停止。71c5aed 为该独立问题增加可解码的终态阶段，随后唯一一次
诊断运行的 unsigned/signed 构建通过，但 Guest 尚未到 entry 就在 startup
Coordination 2,931,055ns 超限。CPU2 entry 的具体失败 guard 因此仍未确定。

这一轮 startup wait 现有 424B 记录可逐段相加：arm 9,882ns、masked WFI 至首采样
775,507ns、首次 timer disable 至采样 1,331,487ns、开 IRQ/再 mask 至采样
803,545ns、末次 disable 至采样 8,188ns、settle 采样 2,446ns。IRQS[0] 不变。
各段末包括原 PMCCNTR 采样，不能把整个 1,331,487ns 都归因 timer disable。
该轮最后的 Recovery 实际为 4,504,904ns；block 回调 3,649,477ns 包含续供等待，
不能把它另称为 Recovery 超额。

## 改动与可证伪问题

block observation v4 继续使用原 256B。v3 的六个保留 word 改存原 grant 起点、
next_operation 已有的 CPU 读数、原 wall 读数、原 settlement 终点、新 grant
起点和到达的阶段 mask。所有数值直接复制已有预算输入，不新增时钟读取。
新增标量操作的真实 CPU 成本仍由原连续预算计入。

这可区分 callback 峰值是否出现在原第一个 PMCCNTR 读数之前、decision 到
settlement、或 settlement 后的原付费等待/新授权过程。不能由两个采样端点推断
某一硬件指令或 host mutex 独占了整个区间，也不能据此赋予硬 WCET 保证。

只在 CPU0、原 I/O active 且未 frozen、当前 callback 尚未 exit 时记录。新
callback 清除上一个 callback 的六个字段；首个拒绝继续冻结。观察不参与 admission、
debit、completion、设备或 Group custody。完整 grant/部分 grant 的路径与原判据相同。
settlement 样本复用原 settle_observing 的 Sample，即使该次 debit 报告超额也保留。

reader 保留 v1–v3 支持。v4 不再把这六个字段标作 wall 端点；缺失步骤是未观察，
回退的 CPU 值标为时钟不确定，不把未知费用当零。全部记录仍为非授权诊断。

## 已完成的检查

21 个 host 方法通过，覆盖真实 observer、原 scratch transfer/drain 调用以及
真实 RecoveryBatches 和原 ledger 的 admission/refill/error 行为。新增行为用例
检查不增加 clock read、CPU/callback 作用域、冻结不覆盖、下一 callback 清零和
decoder 的缺失/回退/未知阶段。增加时钟读取或移除 custody guard 的两个负向控制
均被行为用例拒绝。格式门通过。这些 host 输入不预测原生时序，不属于 L2 通过。

新诊断 Guest 的 source、工具、原输入及 raw trace 由原 native driver 绑定；在
固定源码之后运行一次以检验上述分段假设。既有失败全部保留，不反复运行未改镜像
来选择成功样本。

## v4 的唯一实际运行

固定 source `3eac252f70586cb3f67ab43deeae84c520c2d21b`，原 runtime-thread
输入、Rust 1.95.0、锁定 QEMU 与两个预算阈值均未变化。unsigned/signed 构建通过；
Guest 在业务 READY 前再次因 Coordination 2,163,087ns 超过 2ms 而失败，未到
entry。两次新诊断均为不同已固定的观察源码；没有重跑未改镜像。

v4 冻结在 sector 2304、part 3、begin 的 stage 36（status_checked_before_capacity）。
stage mask 13 表示到达 decision、settlement、full refill attempt，未获得新 grant。

| 原观测边界 | CPU 计数 / 差值 |
| --- | ---: |
| 原 grant 起点 | 239,926,043 |
| callback 入口 | 244,444,082 |
| 原 decision 采样 | 244,445,008 |
| 原 settlement 采样 | 244,448,744 |
| callback 入口至 decision | 926ns |
| decision 时本 grant 已用 | 4,518,965ns |
| decision 至 settlement | 3,736ns |
| 本 Recovery 实际结算 | 4,522,701ns |
| 后续 Coordination wait 实际 | 2,163,087ns |
| callback 返回后的诊断端点 | 247,953,744 |

这个 grant 已用超过原 media continuation 4.5ms 截止点，正常结算后去请求新
grant；它没有超过 8ms。随后 wait 的 Coordination 门拒绝，没有新 Recovery
供给。callback 总计 3,509,662ns 还包含等待与拒绝后的返回尾部，不能全归给旧
Recovery，也不能把拒绝后的费用当作原 grant 的扩展。

wait 的原六段为 10,306 + 1,535,576 + 599,602 + 12,417 + 2,290 + 2,896
= 2,163,087ns，IRQS[0] 全程不变。仍须区分各段内的 WFI 返回、timer 写、
PMCCNTR 端点等成本；本次没有复现 F05/F06 的原 7ms Recovery 回调问题，不能
据此判定那两次原失败的同一根因。CPU2 entry 共尾仍 OPEN。

`evidence/f02-startup-callback-observation-20261214/` 保留本次原始运行、ELF、
完整来源与工具/输入绑定、host 日志、两个负向控制的实际 Rust 源码和日志及受测
patch。verify.py 检查材料散列和原 256B，不把诊断升级为验收。

## 公开分支组合

在 `fdcdcb62` 之后组合本项，刷新原始源码绑定。137 个 Python 方法、AArch64 arena release typecheck 和格式门通过；证据完整性校验通过。此组合未新增 Guest，仍只提供原 256B 观察的分段能力，未改变费用或验收判定。组合日志在本项 evidence 的 `integration/`。
