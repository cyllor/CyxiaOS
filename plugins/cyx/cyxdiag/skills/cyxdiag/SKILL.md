---
name: cyxdiag
description: "Use when CyxDiag is selected or when diagnosing, locating, reproducing, tracing, or verifying a fault or regression in CyxiaOS."
---

# CyxDiag 统一诊断入口

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/diagnostic-contract.md`。遵守已确认架构约束、授权和证据要求；未解决的规范冲突明确报告；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

按故障涉及的边界选择技能，跨域时组合检查，不给任何资源域设架构优先级。若技能不可独立调用，按对应检查主题与本目录通用契约工作，不依赖其他插件。

| 诊断主题 | 专业技能 |
|---|---|
| 根因分析 | `cyx-root-cause-diag` |
| 内核故障定位 | `cyx-kernel-diag` |
| 内存问题定位 | `cyx-memory-diag` |
| 并发问题定位 | `cyx-concurrency-diag` |
| 性能瓶颈定位 | `cyx-performance-diag` |
| 硬件故障定位 | `cyx-hardware-diag` |
| 分布式故障定位 | `cyx-distributed-diag` |
| AI 系统故障定位 | `cyx-ai-systems-diag` |
| 系统服务故障定位 | `cyx-service-diag` |
| 日志与遥测分析 | `cyx-observability-diag` |
| 构建与链接诊断 | `cyx-build-diag` |
| 回归问题定位 | `cyx-regression-diag` |
| 故障复现与验证 | `cyx-repro-diag` |

统一流程：故障判据与影响 → 采集证据/正常基线 → 复现与最小化 → 候选假设 → 逐一验证 → 根因状态与因果链 → 最小修复建议 → 回归判据及移交。只读优先；未授权不执行修改。若没有复现条件或证据，给出下一步诊断计划而非宣称已经定位。

## Linux 应用兼容增量

涉及 Linux 应用兼容、运行时、ABI 或对应迁移/审核/验证时，读取本目录 `references/linux-app-compatibility.md`。固定构建、ABI/Profile、runtime/app 与工作流，沿装载、ABI、续执行及原生后端找首次失效；V01–V05 用作可证伪诊断场景，不直接当作已确认根因。
