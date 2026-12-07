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

## Linux 应用兼容增量

涉及 LAC 时，从可信进程 ABI 绑定追踪入口、编号分派和有限 continuation；覆盖 0x40/0x50 冲突、fork/exec 提交、信号返回与 main 前线程初始化，保持原生调度唯一权威；将相关设计、直接依赖和阶段退出判据写入适用模板，未批准选择保持 Proposed。
