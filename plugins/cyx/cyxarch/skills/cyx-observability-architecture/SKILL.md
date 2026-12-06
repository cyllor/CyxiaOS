---
name: cyx-observability-architecture
description: "Design logs, metrics, telemetry, tracing, crash evidence, observability budgets and integrity."
---

# 可观测性架构

先读取 `references/architecture-baseline.md` 与 `references/design-contract.md`。先按基线的版本规则采用最新已确认规范；仅对尚未解决的冲突记录证据与待决策状态。

## 专业设计步骤

1. 定义可观测目标、事件与指标、来源、时钟/关联 ID、敏感数据与保留约束；区分诊断证据与模型推断。
2. 设计采集、缓冲、聚合、持久化、查询、丢弃与背压；日志/遥测不应阻塞业务热路径或破坏隔离。
3. 为各机制、资源与服务同等接入遥测，校验伪造/污染、时序不一致及权限，明确 AI 仅消费授权信息并提供建议。
4. 比较采样与追踪方案，定义丢失率、开销、完整性、诊断可复现性及故障下可观测验证。

## 交付与完成判据

输出需求映射、职责/接口、适用假设、方案对比、基线合规结论、验证方法和开放问题。每项重要决定有证据或标 Proposed；每项验收有明确判据或 TBD；未运行测试不得标通过。按任务选用本地模板：
- `references/templates/HLD.md`
- `references/templates/ICD.md`
- `references/templates/AVP.md`

## Linux 应用兼容增量

涉及 LAC 时，为兼容调用、续执行、FD/OFD、页/映射和运行时代际提供可关联的原键与版本证据；保留丢失/截断和探针扰动，证据绑定构建、Profile、包与工作流，不能从截图推定通过；将相关设计、直接依赖和阶段退出判据写入适用模板，未批准选择保持 Proposed。
