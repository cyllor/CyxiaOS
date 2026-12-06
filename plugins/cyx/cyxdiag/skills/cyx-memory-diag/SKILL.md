---
name: cyx-memory-diag
description: "Use for CyxiaOS memory leaks, use-after-free, bounds errors, corruption, fragmentation, address translation faults, and allocation failures."
---

# 内存问题定位

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/diagnostic-contract.md`。遵守已确认架构约束、授权和证据要求；未解决的规范冲突明确报告；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

1. 记录分配器/页表/对象模型实际契约、构建 ID、内存压力、地址空间及故障类型；根据符号和映射解释地址。
2. 核对分配/释放/引用/映射配对、所有权、对象生命周期、越界、整数溢出、对齐、未初始化、页权限、TLB 一致性和 DMA 所有权；区分虚拟、物理、保留、缓存和真实泄漏。
3. 使用有界采样、分配追踪、隔离环境下的 sanitizer/guard page（仅工具链支持时）或最小压力实验，记录探针开销；检测首个非法写入/释放，不仅检测后续崩溃。
4. 对碎片区分内部/外部碎片及工作负载效应；比较正常基线、时间序列、请求大小和回收行为；验证内存耗尽时的错误语义。
5. 输出对象/地址关联证据、根因假设、可复现用例、生命周期修复与回归条件，避免虚构内存占用。

## Linux 应用兼容增量

涉及 LAC 时，区分 VMA、物理页、COW 承诺、文件脏状态和共享映射所有者；按 V04 追踪 fork 后跨地址空间撤销、TLB 代际与页复用，不能把任务退出、超时或 FD close 当作安全回收证据。
