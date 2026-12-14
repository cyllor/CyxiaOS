# 单次 pre-WFI 分段诊断结果

本记录属于独立诊断变体，正式本地首轮 587 FAIL 与 GitHub CI 结果保持各自原状态。

- 诊断源码：`00f9b8a97a144a4082241c8f6a82a41f5027b86d`。
- 原始 runner 汇总：**FAIL**；guest：**FAIL**。
- 实际 guest 调用次数：**1**。
- 当前错误：`guest reported SECURE_DEGRADED during before_linux_retirement`。

## 实际签名 ELF 元数据

KernelMetadata 为 **515739 / 524288 bytes**，余量 **8549 bytes**；对正式基线的实际增量为 **96 bytes**；sparse rows 保留 **2048**。

## 原始 v3 分段记录

v3 保留整个 v2 前缀原字段偏移，新增 last/max 各六个 CPU 样本。读时钟、屏障、局部写入及较大 trace 的发布成本均按既有规则完整计费。

### last

总等待 CPU：**2144393 ns**；phase0 前：**10726 ns**；fault=`True`；样本单调=`True`。

| 分段 | CPU ns |
|---|---:|
| sample_gap_tail_and_trace | 1722 |
| probe_initialization | 791 |
| probe_stores_and_deadline_conversion | 1612 |
| clock_read_deadline_check_and_arm_entry | 911 |
| CVAL_write_and_sample | 3215 |
| CTL_write_and_sample | 1413 |
| sample_publication_and_phase0_clock_reads | 1062 |
| phase0_to_WFI_return | 777447 |
| WFI_return_to_timer_deasserted | 1345243 |
| timer_deasserted_to_IRQs_remasked | 3806 |
| IRQs_remasked_to_final_disable | 4387 |
| final_disable_to_settlement | 2784 |

WFI 段 CPU：777447 ns；所有阶段 IRQ 计数为零：True。

### max

总等待 CPU：**2144393 ns**；phase0 前：**10726 ns**；fault=`True`；样本单调=`True`。

| 分段 | CPU ns |
|---|---:|
| sample_gap_tail_and_trace | 1722 |
| probe_initialization | 791 |
| probe_stores_and_deadline_conversion | 1612 |
| clock_read_deadline_check_and_arm_entry | 911 |
| CVAL_write_and_sample | 3215 |
| CTL_write_and_sample | 1413 |
| sample_publication_and_phase0_clock_reads | 1062 |
| phase0_to_WFI_return | 777447 |
| WFI_return_to_timer_deasserted | 1345243 |
| timer_deasserted_to_IRQs_remasked | 3806 |
| IRQs_remasked_to_final_disable | 4387 |
| final_disable_to_settlement | 2784 |

WFI 段 CPU：777447 ns；所有阶段 IRQ 计数为零：True。

## 与正式本地首轮的比较

| 指标 | 正式本地首轮 587 | 单次诊断变体 |
|---|---:|---:|
| Coordination fault CPU | 3,839,597 ns | 2,144,393 ns |
| phase0 前 CPU | 3,758,851 ns（97.897%） | 10,726 ns（0.500%） |
| WFI 段 CPU | 63,143 ns | 777,447 ns |
| WFI 返回至 timer 去使能 CPU | 10,935 ns | 1,345,243 ns |

**原来的约 3.759 ms pre-phase0 异常没有复现，主要成本转移到 WFI 返回及 timer 去使能附近。** 本次 timer arm 的 CVAL/CTL 测量区间分别只有 3,215 / 1,413 ns。两次都出现 Coordination fault，但并非相同启动阶段与同一测量热点。

本次原始 trace 为 29 行未 seal 前缀，首次 Coordination 违约位于零基 row 28、窗口 5 → 6，第 6 次等待；media trace 已开始，但其开始后尚没有一个 Recovery grant 完成，串口也未出现 BOOT_RECONCILE。protected report 全零，仍没有进入 EL0 epoll。

## 结论边界

单次诊断不支持宣布 CVAL/CTL 为根因，也不支持宣布问题已修复。观测本身增加屏障/PMU读取并改变布局和时序；成本分布变化可能涉及观测扰动或环境变化，现有证据无法区分。不能从这一次运行推出所有平台、调用或 CI 失败的共同根因。

原始预算、计费规则、工作负载和业务判定未变；没有循环重试。实际源补丁、预登记命令、host 6 项等待顺序守卫与 1 项布局/发布守卫记录位于同一 records 目录。
