---
name: cyx-resource-architecture
description: "Design OS resource ownership, allocation, quotas, accounting, reclamation and cross-resource coordination."
---

# 资源管理架构

先读取 `references/architecture-baseline.md` 与 `references/design-contract.md`。先按基线的版本规则采用最新已确认规范；仅对尚未解决的冲突记录证据与待决策状态。

## 专业设计步骤

1. 列明计算、内存、存储、网络、设备、能源等适用资源以及所有权、容量、单位、预算和回收语义。
2. 设计资源管理/执行接口、准入、配额、优先关系、过载和背压；检查饥饿、反转、泄漏、跨资源死锁。
3. 为每类资源定义同等架构地位的异步 AI 建议接入、独立校验与确定性回退；不把 CPU、VM、日志文件系统划为首要域。
4. 对比资源管理组织候选，规定容量、延迟、隔离、恢复验证与资源预算。

## 交付与完成判据

输出需求映射、职责/接口、适用假设、方案对比、基线合规结论、验证方法和开放问题。每项重要决定有证据或标 Proposed；每项验收有明确判据或 TBD；未运行测试不得标通过。按任务选用本地模板：
- `references/templates/HLD.md`
- `references/templates/ICD.md`
- `references/templates/AVP.md`
