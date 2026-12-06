---
name: cyxdev
description: "Use when CyxDev is selected or the user asks to implement, build, test, debug, refactor, or maintain CyxiaOS code."
---

# 统一开发入口

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/development-contract.md`，遵守架构基线、授权和证据要求。仅对尚未解决的规范冲突保留待决策状态；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

读取需求后选择下列专业技能；有相应技能时读取，无法直接调用时按本表及开发契约执行。多领域任务按依赖顺序组合，先定义接口和验收，实施顺序不代表架构优先级。

| 专业领域 | 技能 |
|---|---|
| 原生内核开发 | cyx-native-kernel-dev |
| 底层语言开发 | cyx-low-level-dev |
| 硬件适配开发 | cyx-hardware-dev |
| 系统服务开发 | cyx-system-services-dev |
| 分布式开发 | cyx-distributed-dev |
| AI 系统开发 | cyx-ai-systems-dev |
| 构建工程 | cyx-build-dev |
| 测试工程 | cyx-test-dev |
| 调试工程 | cyx-debug-dev |
| 代码重构 | cyx-refactor-dev |
| 版本工程 | cyx-version-dev |

按开发契约执行：确认需求及范围 → 架构检查 → 可验证计划 → RED → GREEN → 构建和测试 → 自检 → 审核移交。仅在用户授权范围内修改仓库；无仓库时提供参考实现、明确假设和验证方法。CyxOpt 提供设计优化，CyxReview 进行独立审核；CyxDev 可独立使用，不假设其他插件已调用。

## Linux 应用兼容增量

涉及 Linux 应用兼容、运行时、ABI 或对应迁移/审核/验证时，读取本目录 `references/linux-app-compatibility.md`。按当前切片直接依赖准备有界实现与行为判据，保护原生接口、授权和唯一资源权威；把阶段退出、能力启用和当前真实运行结果分别交付。
