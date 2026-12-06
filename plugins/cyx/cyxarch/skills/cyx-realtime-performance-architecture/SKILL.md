---
name: cyx-realtime-performance-architecture
description: "Design latency and throughput budgets, predictability, scalability, resource bounds and performance views."
---

# 实时与性能架构

先读取 `references/architecture-baseline.md` 与 `references/design-contract.md`。先按基线的版本规则采用最新已确认规范；仅对尚未解决的冲突记录证据与待决策状态。

## 专业设计步骤

1. 定义负载、实时类别、截止期、吞吐、尾延迟与资源约束；区分硬实时与统计指标，不假设目标数值。
2. 拆解端到端路径预算，分析调度、锁、IPC、缓存、I/O、DMA、队列和干扰；计算或标注不可确定的最坏界。
3. 在统一 CPU 调度中隔离控制面与业务的任务/主体预算，迁核不清零累计消耗，必要恢复供给独立保留；热路径不等待模型。对 OFF、饱和、优先级反转、背压和退化场景定义确定性处理。
4. 比较关键架构候选，设置可复现实验、基准、测量环境与统计/最坏情况判据；不虚构性能数据。

## 交付与完成判据

输出需求映射、职责/接口、适用假设、方案对比、基线合规结论、验证方法和开放问题。每项重要决定有证据或标 Proposed；每项验收有明确判据或 TBD；未运行测试不得标通过。按任务选用本地模板：
- `references/templates/HLD.md`
- `references/templates/AVP.md`
- `references/templates/ADR.md`

## Linux 应用兼容增量

涉及 LAC 时，按真实平台冻结有限试验配置、预登记阈值及原生业务供给，分析 syscall、fork/COW、FD/VMA/等待结构的最坏工作量；原型校准形成新 Profile，不以 QEMU 或均值证明实体最坏时延；将相关设计、直接依赖和阶段退出判据写入适用模板，未批准选择保持 Proposed。
