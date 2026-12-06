---
name: cyx-performance-diag
description: "Use for CyxiaOS latency, throughput, CPU, cache, scheduling, memory bandwidth, I/O, resource contention and performance regressions."
---

# 性能瓶颈定位

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/diagnostic-contract.md`。遵守已确认架构约束、授权和证据要求；未解决的规范冲突明确报告；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

1. 定义指标、单位、测量位置、负载模型、硬件/频率/温度/拓扑、构建和正常基线。记录样本量、预热、重复测量及尾延迟分位数，区分平均与最坏情况。
2. 优先选择有界低扰动采样、计数器和阶段计时；区分 CPU 执行、排队、锁等待、I/O、缺页、缓存/TLB、带宽、热降频等；计数器语义需按平台确认。
3. 比较关键路径/火焰图/队列与资源利用率，建立瓶颈假设；用控制变量的 workload 或隔离实验验证，不凭相关性认定原因。不将合成基准等同实机业务。
4. 检查统一 CPU 调度中的主体预算、迁核累计计账、业务热路径是否等待模型及异常降级的资源争用；核对可选接入/OFF 的本地必要供给，不借诊断绕过权限、预算或架构地位。
5. 输出瓶颈证据、测量方法/实际值（仅有实测时）、成本分解、替代解释、优化移交与回归门槛建议。

## Linux 应用兼容增量

涉及 LAC 时，固定平台、包、Profile、工作流与原生受保护负载；分解 syscall、exec/fork、COW、等待和回收成本，比较冷 OFF/多核及压力。区分统计尾延迟与最坏界，阈值校准形成新配置，不改写历史 PASS。
