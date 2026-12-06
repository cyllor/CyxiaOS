---
name: cyx-refactor-dev
description: "Use when refactoring CyxiaOS modules, removing duplication, restructuring interfaces, reducing coupling, or addressing technical debt without changing approved behavior."
---

# 代码重构

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/development-contract.md`，遵守架构基线、授权和证据要求。仅对尚未解决的规范冲突保留待决策状态；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

1. 确定重构目标、现有行为、公开接口/ABI、调用图、依赖及性能预算；明确哪些行为保持、哪些变化已获批准，不用重构掩盖架构变更。
2. 建立行为保护测试或契约快照；选择可回退的小步，保持构建可用，必要时用明确版本迁移或适配层维持调用者兼容。
3. 实施最小接口与模块变更，检查所有权、并发、错误传播及热路径成本。避免无关格式化、大范围重写或未批准依赖；对真正的算法优化先与设计约束对齐。
4. 比对行为、接口/ABI、构建和测试结果，必要时做可重复性能对比；报告迁移、兼容性、剩余技术债及每步回退条件。

## Linux 应用兼容增量

涉及 LAC 时，迁移旧静态 musl/桌面子集或 NativeOs 路径时明确受保护 ABI 绑定和原生调用/wire 不变项；去除 CPU0/AI_DIRECT 依赖须单独验证。保持 FD/OFD、原请求键、授权与完成责任，重构通过不等于新增 glibc 工作流通过。
