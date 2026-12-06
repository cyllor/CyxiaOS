---
name: resource-management
description: "Use when designing CPU or task scheduling, virtual memory, allocators, storage/filesystem, device I/O, networking, power or other OS resource mechanisms."
---

# 系统资源管理算法

先阅读本技能目录的 `references/architecture-baseline.md`。适用任务同时遵守其中所有架构基线和通用工程契约。按基线的版本规则采用已确认的新规范；仅对尚未解决的冲突报告双方证据与待决策状态，不重复询问已经确认的方向。

## 工作步骤

1. 列出适用资源及其统一架构地位；定义分配单位、容量、生命周期、租约/配额、回收与隔离语义。
2. 明确目标与约束：实时截止期、吞吐、公平性、尾延迟、能耗、内存占用、碎片或持久性，明确冲突优先规则。
3. 按资源比较合适候选：调度可比较 EDF、固定优先级、加权公平；内存可比较 buddy/slab、不同置换；存储可比较日志/写时复制；网络可比较流量队列和背压。它们都是候选而非已确定方案。
4. 定义准入、快路径、慢路径、回收、过载、优先级反转、饥饿、死锁和资源耗尽语义；对持久化机制明确原子性、顺序和崩溃恢复。
5. 若引入 AI，保持确定性基线和独立策略校验；建议异步进入候选集，执行面只用已验证授权版本，绝不等待模型。所有资源/机制/服务同等 AI 接入地位。
6. 通过不同负载、资源上限和故障注入检验性能及不变量；输出指标、接口、状态转换、算法复杂度和回退条件。

## Linux 应用兼容增量

涉及 LAC 时，量化 fork/COW 承诺、FDtable/OFD、共享映射、SCM 在途图、等待和信号对象的预算及回收供给；普通额度耗尽与 OFF 不消除既有完成/恢复责任，物理停止、引用退休与 UNKNOWN 分别处理。
