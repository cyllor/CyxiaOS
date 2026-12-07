---
name: cyx-repro-diag
description: "Use for CyxiaOS minimal reproduction, replay, property tests, fault injection, hypothesis tests and fix verification."
---

# 故障复现与验证

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/diagnostic-contract.md`。遵守已确认架构约束、授权和证据要求；未解决的规范冲突明确报告；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

1. 定义原始故障及精确 oracle（正确值、状态不变量、错误或性能门槛），保存最小必要环境、输入、构建 ID、时钟/种子与配置。
2. 在安全、授权的隔离环境验证原始场景，逐次删减输入、依赖、调用或条件并重跑判据，记录每次结果；间歇故障报告复现率与样本数。
3. 为候选根因设置可证伪预测与对照，单变量测试；故障注入需明确故障模型、预算、观察窗口、停止条件、清理及回退，禁止未授权生产操作。
4. 修复前记录 RED；修复后由授权执行 GREEN，并再次运行原始、边界、负载、并发、故障恢复及相关平台场景（按适用性）。未执行标未验证，未复现标未复现，不视为修复。
5. 输出独立可重放步骤或测试草案、实际结果、残余风险、覆盖不足与 CyxDev/CyxReview 移交材料。

## Linux 应用兼容增量

涉及 LAC 时，固定应用/依赖字节、ABI/Profile、平台、工作流输入与判定器；按直接依赖组合 V01–V05、OFF/额度耗尽/保管者重建负例。分别记录静态、宿主/模型、QEMU、实体复现，未执行保持 NOT_RUN。
