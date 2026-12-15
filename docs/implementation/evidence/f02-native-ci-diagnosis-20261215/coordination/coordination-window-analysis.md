# 原始 19f6：Coordination 失败末窗累计重放

证据说明：`coordination-window-evidence.zip` 无损保留下文的 26 个原始文件；先在本报告所在目录解压即可恢复下文全部相对路径。打包前后散列见 [archive.json](archive.json)。

## 结论

原 Native owner run **49366991981** 的这 8 份样本均已到达 `BUSINESS_READY`。按原始代码的计量规则重放，**8/8 都在最后一段 scope 0 gap 才首次越过 kernel Coordination 的 2,000,000 ns 累计限额**。UART `COORD_OVERRUN a` 是触发越限的最后一段 actual CPU 用量；`a` 本身不是整个窗口的累计用量。最后一段的终点与 UART `b` 逐份相等，`c=0` 与该段未跨窗一致。

本结论定位到实际的计量拒绝机制，尚未证明导致执行开销或唤醒频率的根因。没有把它归因为 PMU、runner、应用退出或 entry guard 错误，也没有更改预算、判据或生产源码。

## 不可混用的原件身份

- 源提交：`19f6e3cf796a0b695b6cd8a70cb3e7263f3f0b6a`。
- 源 tree：`ef119e627c0a26992b960f57162cdf3b680c50e3`。
- 八份原件都来自同一个 [Native owner run 49366991981](https://github.com/cyllor/CyxiaOS/actions/runs/49366991981)，各自的 job、artifact ID、完整 ZIP SHA-256、signed ELF SHA-256、原始串口证据和源清单哈希保存在 [coordination-window-analysis.json](coordination-window-analysis.json)。
- 本报告不纳入 6d287 或 b65 的后续运行，不代替其他三个原失败阶段的诊断。原 [report.md](../report.md) 与 [diagnosis.json](../diagnosis.json) 保持原字节；本次结果 JSON 记录了其未变的 SHA-256。

## 最后一段如何跨过 2 ms

下表单位全部是 **ns**。`末窗` 为从零开始的 100,000,000 ns 对齐窗口编号；累计值仅到原始失败记录的终点。

| 模式 | 末窗 | 最后 gap 前累计 | 最后 gap（UART a） | gap 后累计 | 超出 2 ms |
|---|---:|---:|---:|---:|---:|
| jit | 574 | 1,997,220 | 4,839 | 2,002,059 | 2,059 |
| provider | 425 | 1,975,142 | 34,321 | 2,009,463 | 9,463 |
| provider-dynamic | 348 | 1,964,947 | 40,628 | 2,005,575 | 5,575 |
| runtime-continuation | 230 | 1,963,419 | 43,896 | 2,007,315 | 7,315 |
| runtime-fork | 579 | 1,942,573 | 62,768 | 2,005,341 | 5,341 |
| runtime-parallel | 233 | 1,984,593 | 23,283 | 2,007,876 | 7,876 |
| runtime-arena | 236 | 1,971,181 | 34,252 | 2,005,433 | 5,433 |
| runtime-epoll | 410 | 1,982,192 | 34,562 | 2,016,754 | 16,754 |

八份末窗的 Coordination **总类别**累计仅为 2,156,263–2,286,447 ns，全部类别合计为 2,185,589–3,040,645 ns。它们分别低于 8,000,000 ns 类别上限和 70,000,000 ns 总上限；实际越限的是独立的 kernel Coordination 2,000,000 ns 子额。

### 末窗各项贡献

`scope 0` 与 paid kernel Coordination 共同消耗 kernel 的 2 ms；paid role Coordination 只计入 Coordination 总类，Recovery 计入自己的类别。表内 `次数 / CPU ns` 均来自已记录区间，不是按墙钟推算。

| 模式 | scope 0 次数 | scope 0 合计 | 最大 scope 0 段 | paid kernel Coord 次数 / 合计 | paid role Coord 合计 | paid Recovery 次数 / 合计 |
|---|---:|---:|---:|---:|---:|---:|
| jit | 38 | 1,453,139 | 578,543 | 1 / 548,920 | 273,371 | 1 / 548,307 |
| provider | 63 | 1,589,331 | 462,709 | 1 / 420,132 | 222,541 | 7 / 679,485 |
| provider-dynamic | 63 | 1,652,720 | 385,352 | 2 / 352,855 | 218,194 | 7 / 816,876 |
| runtime-continuation | 69 | 1,587,923 | 281,030 | 3 / 419,392 | 153,573 | 1 / 413,848 |
| runtime-fork | 30 | 1,465,415 | 604,223 | 1 / 539,926 | 281,106 | 1 / 690,956 |
| runtime-parallel | 99 | 1,403,445 | 290,555 | 5 / 604,431 | 148,387 | 1 / 379,419 |
| runtime-arena | 72 | 1,585,197 | 319,475 | 3 / 420,236 | 159,073 | 1 / 21,083 |
| runtime-epoll | 70 | 1,570,694 | 460,583 | 1 / 446,060 | 215,126 | 11 / 147,738 |

这八份的 paid role Coordination 都是 slot 8（role index 7，Supervisor），每个末窗一段；没有借用其额度到 kernel 子额。每份末窗有一段 8,000,000 ns reservation 的 Recovery；provider、provider-dynamic 另各有 6 段 100,000 ns reservation，合计实际用量分别 141,554、152,104 ns；runtime-epoll 另有 10 段，合计 126,587 ns。**可见全前缀中所有 paid turn 都未超自身 quota/deadline，也没有跨窗结算。**这不等于整个工作负载已经通过验收。

## 重放严格使用原始规则

依据固定提交的 [`Cpu0BudgetLedger::account_coordination_gap`](https://github.com/cyllor/CyxiaOS/blob/19f6e3cf796a0b695b6cd8a70cb3e7263f3f0b6a/crates/kernel-core/src/control_plane/role_budget_v0199.rs#L296)、[`settle`](https://github.com/cyllor/CyxiaOS/blob/19f6e3cf796a0b695b6cd8a70cb3e7263f3f0b6a/crates/kernel-core/src/control_plane/role_budget_v0199.rs#L869) 和 [`Trace::record`](https://github.com/cyllor/CyxiaOS/blob/19f6e3cf796a0b695b6cd8a70cb3e7263f3f0b6a/kernel/src/arch/aarch64/production/signed_budget_trace.rs#L225)：

1. 每行 actual CPU = 本行 CPU tick − 上一行 CPU tick；首行减 header 的 origin tick。原 [`timer::cpu_ns`](https://github.com/cyllor/CyxiaOS/blob/19f6e3cf796a0b695b6cd8a70cb3e7263f3f0b6a/crates/arch-aarch64/src/timer.rs#L64) 对已锁定 QEMU 计量后端作恒等换算，不用墙钟充当 CPU 时间。本次没有独立认证该后端的物理真实性。
2. `scope=0` 调用原 `account_coordination_gap`；`scope=4` 是 paid kernel Coordination；`scope=5` 是 paid Recovery；`scope=4294969348` 解出 Coordination、role slot 8、一个 return，不能把高位 return 误当类别或 kernel 工作。
3. `ending_ns=max(end−1,start)` 保持半开区间语义。跨窗 gap 对两个端点窗口都检查保守上界，actual **只计一次、整段计入后触及窗口**。没有按墙钟比例拆分 PMU 用量。
4. 八份末窗第一行都是从前窗跨入的 scope 0 gap；这部分分别计入 78,841、77,203、84,371、61,534、79,731、61,502、67,482、77,357 ns（顺序同表）。它们已包含在表内 scope 0 合计；最终触发错误的段本身均未跨窗。
5. [`Budget::sample_gap`](https://github.com/cyllor/CyxiaOS/blob/19f6e3cf796a0b695b6cd8a70cb3e7263f3f0b6a/kernel/src/arch/aarch64/production/signed_resident.rs#L1178) 先记录原 receipt，再检查 overrun，并把 `receipt.actual_ns` 输出为 Fault 的 `used`。因此最后一条失败段应存在于轨迹内，而 UART `a` 不会自动显示累计值。

重放器 [ledger-replay.rs](coordination-window-evidence.zip) 逐字提取原 ledger 的相关方法，适配层只读取文件并从已观察到的 Turn 记录构造结算输入；它没有重新验证角色身份或调用完整 reservation admission。[source-extracts.json](coordination-window-evidence.zip) 记录原文件和每个提取块的哈希。15,718 行的 Rust 结果与独立 Python 账目重算逐行相同，累计 lifetime charge 精确等于首末 CPU tick 差。

## 等待探针与 2 ms 唤醒的直接证据

每份 `failure-startup-wait-trace.bin` 只保留 latest / maximum 两个记录，序列均为偶数，且 latest 的起止墙钟、CPU tick 能与 budget trace 的一个 scope 0 区间四点精确匹配。

| 模式 | latest deadline−start ns | latest 实际墙钟 ns | latest CPU ns | latest fault | 与最后错误段匹配 |
|---|---:|---:|---:|---:|---|
| jit | 1,994,752 | 2,077,456 | 43,441 | 0 | 否 |
| provider | 1,994,304 | 2,068,352 | 34,321 | 1 | 是 |
| provider-dynamic | 1,996,816 | 2,063,744 | 40,628 | 1 | 是 |
| runtime-continuation | 1,997,792 | 2,199,840 | 43,896 | 1 | 是 |
| runtime-fork | 1,994,624 | 2,116,368 | 62,768 | 1 | 是 |
| runtime-parallel | 1,998,032 | 2,043,472 | 23,283 | 1 | 是 |
| runtime-arena | 1,997,792 | 2,318,736 | 34,252 | 1 | 是 |
| runtime-epoll | 1,996,016 | 2,068,160 | 34,562 | 1 | 是 |

其中 7 份 latest wait 的 `fault=1`，其 CPU 差精确等于最后的 UART `a`。jit 的 latest wait 成功，消耗 43,441 ns 后 kernel 累计为 1,992,310 ns；随后两个 gap 依次为 4,910 和 4,839 ns，后者才触发累计越限。

### 源码联系及尚未证明的部分

原 [`run_tasks`](https://github.com/cyllor/CyxiaOS/blob/19f6e3cf796a0b695b6cd8a70cb3e7263f3f0b6a/kernel/src/arch/aarch64/production/signed_resident.rs#L3256) 在普通角色、console 和 settlement 处理后，若 `settlement_poll_needed()` 为真，会把下次 wake 缩至 `now + SETTLEMENT_WALL_NS`；该常量为 2,000,000 ns。[`settlement_poll_needed`](https://github.com/cyllor/CyxiaOS/blob/19f6e3cf796a0b695b6cd8a70cb3e7263f3f0b6a/kernel/src/arch/aarch64/production/signed_business.rs#L82) 的条件是业务 epoch 活跃或 settlement 被占用，并不只检查当下是否存在待完成记录。该路径与本次 latest 的约 2 ms deadline 相符。

[`idle_until`](https://github.com/cyllor/CyxiaOS/blob/19f6e3cf796a0b695b6cd8a70cb3e7263f3f0b6a/kernel/src/arch/aarch64/production/signed_resident.rs#L1232) 在等待前后都计量 scope 0，运行期 [`wait_until`](https://github.com/cyllor/CyxiaOS/blob/19f6e3cf796a0b695b6cd8a70cb3e7263f3f0b6a/kernel/src/arch/aarch64/production/signed_resident.rs#L3498) 使用 timer 与 WFI；因此现有证据不能称为忙等待。末窗还可观察到多段 1–3 ms 墙钟的 scope 0 区间，其描述性计数保存在 JSON，但这些区间缺少逐段调用 PC 和 pending 状态，不能全部改名为 settlement poll 或 WFI 次数。

可验证的后续问题是：业务仍活跃但没有可处理 settlement 时，固定唤醒是否产生了本可避免的重复工作；以及最大 scope 0 段中哪些调用承担主要成本。本轮只报告这种源码联系和待证风险，没有据此修改 polling、转移记账类别或增加 2 ms 额度。

## 可见范围与保留内容

八份 trace 的 header magic/version/count 都为 0，**均未 sealed**。通过连续非零行、尾部全零、墙钟/CPU 单调、采样 bracket 合法、末行与 UART 一致，可得到内部一致的失败诊断前缀；不能把它标成正式 native verifier PASS。

| 模式 | 可见前缀行数 | 末窗行数 | 原 artifact ID |
|---|---:|---:|---:|
| jit | 2,909 | 41 | 16797759717 |
| provider | 2,195 | 72 | 16798444315 |
| provider-dynamic | 1,811 | 73 | 16798632671 |
| runtime-continuation | 1,222 | 74 | 16796887868 |
| runtime-fork | 2,926 | 33 | 16798109140 |
| runtime-parallel | 1,269 | 106 | 16798128928 |
| runtime-arena | 1,255 | 77 | 16798434276 |
| runtime-epoll | 2,131 | 83 | 16798084473 |

没有发现已保存的非零前缀中存在空行洞或 buffer 满溢；但未封存头没有发布最终 count，也没有覆盖 origin 以前、末行以后、containment 后的执行。末窗是到失败时止的已见部分，不是一个后来成功结束的完整窗口。边界间缺少精确 PMU 采样时，只使用原算法的保守归属，没有插值或补造后续工作。

保留材料位于 [coordination-window-evidence](coordination-window-evidence.zip)：8 份原 trace 的无损 gzip、8 份原 WaitProbe、8 份末窗逐行 TSV、真实 ledger 提取与哈希清单。新保存的 trace / WaitProbe 及原串口逐字核对过原 ZIP 成员；ZIP 本身的 GitHub digest 核对记录沿用原诊断。未复制大型 ZIP 进入可提交材料。

重放可单独用 host `rustc --edition=2024 -O` 编译保留的 `ledger-replay.rs`，把 gzip 解压后的原 `.bin` 路径作为唯一参数；这只运行 host 账目重放器，不启动 Guest。逐行末窗 TSV 与所有保留文件的 SHA-256 已登记在 [coordination-window-analysis.json](coordination-window-analysis.json)。
