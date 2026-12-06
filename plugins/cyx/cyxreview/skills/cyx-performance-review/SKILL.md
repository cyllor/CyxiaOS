---
name: cyx-performance-review
description: "Use for CyxiaOS performance regression, hot paths, real-time behavior, scheduler, storage, I/O, cache, memory pressure, and resource budget reviews."
---

# 性能、实时与资源审核

每次调用先读取本目录 `references/architecture-baseline.md` 和 `references/review-contract.md`。二者是本技能必须遵守的独立基线和审核契约。

阅读 `references/domain-checklists.md` 中性能域。识别热路径、资源上限、工作负载、最坏情况与测量条件；核对算法复杂度、锁争用、分配/复制、缓存、NUMA、I/O、背压、尾时延和饥饿。查证统一 CPU 调度中的控制面任务/主体预算、迁核累计记账、OFF 必要本地供给与业务热路径不等待模型。将理论推导、估算、实测分开；无性能预算时描述风险而非编造达标结论。提出可重复 A/B 基准，固定硬件、构建配置、样本量、预热与分位数；同时验证正确性和性能收益。

## Linux 应用兼容增量

涉及 LAC 时，检查 FD/VMA/等待索引、fork/COW、SCM 图回收、continuation 与恢复的有限最坏工作量；实测绑定平台/包/Profile/工作流及预登记阈值，平均查表复杂度或 QEMU 结果不证明实体最坏时延。
