---
name: cyxiadep
description: "Use when CyxOpt is selected, or when working on CyxiaOS algorithm engineering, systems design, implementation, optimization, or review."
---

# CyxOpt 入口与工作流

先阅读本技能目录的 `references/architecture-baseline.md`。适用任务同时遵守其中所有架构基线和通用工程契约。按基线的版本规则采用已确认的新规范；仅对尚未解决的冲突报告双方证据与待决策状态，不重复询问已经确认的方向。

## 工作步骤

按任务选择下列工作方法；若其他技能可调用，读取相应技能。若只加载了入口，依照其主题的工作步骤并遵循共享基线，不依赖其他插件。

| 任务 | 技能 |
|---|---|
| 算法、数据结构、复杂度 | algorithm-design |
| 原生内核、驱动、平台与资源 | native-kernel-engineering |
| 调度、虚拟内存、存储、I/O、网络等资源 | resource-management |
| 并发、同步、原子操作、内存模型 | concurrent-programming |
| 自治集群、协议、容错 | distributed-algorithms |
| AI 建议与确定性执行机制 | ai-system-engineering |
| 数学、优化、数值稳定性 | mathematical-modeling |
| 不变量、模型检查、正确性证明 | formal-verification |
| 基准测试、性能、实时性 | performance-engineering |
| 隔离、授权、可信边界 | security-engineering |
| 规范实现、测试、代码审查 | implementation-and-review |
| 架构决策、一致性审查、技术调研 | architecture-governance |

工作流：确定任务与已知事实 → 选择技能 → 检查架构约束 → 定义接口、不变量和指标 → 设计并对比 → 实现/证明/测试（按需） → 汇报证据与残余风险。对于跨领域工作依次检查接口和不变量，不把各专业技能视为架构优先级。只在用户授权范围内操作代码。

## Linux 应用兼容增量

涉及 Linux 应用兼容、运行时、ABI 或对应迁移/审核/验证时，读取本目录 `references/linux-app-compatibility.md`。围绕原生唯一权威比较算法与机制，明确有限容量、最坏工作量、授权/完成不变量和精化关系；将模型、原型测量与目标运行证据分别交付。
