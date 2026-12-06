---
name: performance-engineering
description: "Use when investigating latency, throughput, CPU or memory cost, profiling, benchmark design, real-time behavior, or performance regressions."
---

# 性能分析、基准测试与实时性

先阅读本技能目录的 `references/architecture-baseline.md`。适用任务同时遵守其中所有架构基线和通用工程契约。按基线的版本规则采用已确认的新规范；仅对尚未解决的冲突报告双方证据与待决策状态，不重复询问已经确认的方向。

## 工作步骤

1. 定义 KPI、SLO、工作负载、硬件/固件/编译器版本、并发度、资源预算和基线，区分 p50/p95/p99、最坏值、吞吐与功耗。
2. 先测量和定位，控制 CPU 频率、核绑定、预热、NUMA、缓存状态、后台干扰、样本量和重复次数；保留原始数据及命令。
3. 按证据选择 profile/trace/硬件计数器/火焰图、内存追踪或微基准；说明工具开销。逐个改变变量，检验因果假设。
4. 优化算法、数据布局、批处理、拷贝、锁争用、内存分配、I/O 等；对实时性评估阻塞上界、抢占、中断与 WCET 假设。在统一 CPU 调度中保持任务/主体总预算和迁核记账，控制面可选接入，业务热路径不等待模型。
5. 验证正确性和隔离约束不回退，测多负载、尾延迟、最坏情况与回归；提供置信区间或重复数据，未测量只给预期/估算。
6. 输出基线/候选表、测量环境、实际数值、瓶颈证据、代价和回归测试。

## Linux 应用兼容增量

涉及 LAC 时，对固定 Linux 参考、兼容和适当原生路径比较，预登记阈值并绑定平台/包/Profile/工作流；分析 syscall、fork/COW、启动/exec、内存和恢复尾延迟。原型校准生成新修订，QEMU 不证明实体最坏时延。
