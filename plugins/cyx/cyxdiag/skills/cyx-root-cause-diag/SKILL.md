---
name: cyx-root-cause-diag
description: "Use for CyxiaOS root cause analysis, causal chains, fault trees, incident triage, and cross-subsystem failure localization."
---

# 根因分析

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/diagnostic-contract.md`。遵守已确认架构约束、授权和证据要求；未解决的规范冲突明确报告；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

1. 定义症状、正确行为、影响域及故障模型；整理已确认的架构、调用/依赖/资源图和正常对照。
2. 按真实观测建立事件序列和因果图，标记各事件时钟、误差和来源；逆向追踪首个不变量破坏。区分时间相关与因果、直接原因与系统性诱因。
3. 维护候选故障树：触发条件、机制、传播、可反驳预测、支持与反对证据；优先能区分最多分支的低风险实验。
4. 建立最小复现或重放并与正常对照，验证因果链及主要替代解释。多根因或共同原因分别记录；证据缺失则保留待验证，不用“最后出现的错误”代替根因。
5. 输出根因状态、故障树、证据索引、影响范围、最小修复方向及回归判据。

## Linux 应用兼容增量

涉及 LAC 时，按固定构建、ABI/Profile、runtime/app 与工作流建立因果链，区分 Linux 语义差异、原生后端偏离和环境缺失；V01–V05 仅作为竞争假设，不能从审计建议直接宣布根因。
