---
name: cyx-kernel-architecture
description: "Design kernel organization, privilege boundaries, boot, exceptions, interrupts, IPC and foundational mechanisms."
---

# 内核架构设计

先读取 `references/architecture-baseline.md` 与 `references/design-contract.md`。先按基线的版本规则采用最新已确认规范；仅对尚未解决的冲突记录证据与待决策状态。

## 专业设计步骤

1. 盘点现有或候选内核类型、ISA、特权级和启动假设；未批准的内核类型保持开放。
2. 分解启动、异常、中断、调度、内存、IPC、设备边界；规定上下文、可阻塞性、对象生命周期、共享状态与所有权。
3. 设计用户/内核态与平台层的可信接口，定义隔离、重入、资源耗尽、回收、故障传播与恢复不变量。
4. 比较内核组织与调用路径，给出开销预算、可移植性和故障验证；AI 接入不得同步阻塞内核热路径。

## 交付与完成判据

输出需求映射、职责/接口、适用假设、方案对比、基线合规结论、验证方法和开放问题。每项重要决定有证据或标 Proposed；每项验收有明确判据或 TBD；未运行测试不得标通过。按任务选用本地模板：
- `references/templates/HLD.md`
- `references/templates/LLD.md`
- `references/templates/AVP.md`
