---
name: cyx-observability-diag
description: "Use for CyxiaOS logs, traces, telemetry, crash dumps, event correlation, timestamp alignment and observability gaps."
---

# 日志与遥测分析

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/diagnostic-contract.md`。遵守已确认架构约束、授权和证据要求；未解决的规范冲突明确报告；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

1. 记录来源、采样周期、采集配置、构建 ID、时间域/时区、单调时钟与墙钟关系、丢失/截断/环形覆盖、脱敏范围和数据完整性。
2. 使用实际字段关联请求/任务/线程/CPU/节点/策略版本，按可验证时间区间和因果顺序整理事件；不要强行排序时钟误差内的事件。
3. 识别首个异常及前后状态，区分采样缺失、重复上报、告警误报和真实异常；日志缺失不证明事件未发生。以正常样本和其他独立数据源交叉验证。
4. 设计低扰动、限速、最小字段的临时观测建议，明确权限、隐私、存储、过载与清理；未经授权不增加生产探针。
5. 输出脱敏时间线、证据索引、数据质量限制、关联假设、下一项最有判别力的观测及验证建议。

## Linux 应用兼容增量

涉及 LAC 时，关联应用、ABI、原请求、FD/OFD、映射和运行时代际事件，记录轨迹丢失、时钟差和探针扰动；绑定构建/Profile/包及判定器，应用截图或日志缺失不证明通过或已停止。
