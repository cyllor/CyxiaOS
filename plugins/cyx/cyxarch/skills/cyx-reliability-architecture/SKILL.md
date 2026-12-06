---
name: cyx-reliability-architecture
description: "Design resilience, fault domains, containment, degraded modes, recovery and continuity."
---

# 高可靠架构

先读取 `references/architecture-baseline.md` 与 `references/design-contract.md`。先按基线的版本规则采用最新已确认规范；仅对尚未解决的冲突记录证据与待决策状态。

## 专业设计步骤

1. 列出故障模型、严重性、故障域、依赖、关键状态与恢复目标；RTO/RPO 仅在需求确认时定值。
2. 定义故障检测、隔离、确定性降级、重启、恢复、冗余/仲裁（按适用）、数据一致性与故障传播界限。
3. 检查公共原因失效、级联、重试风暴、恢复冲突；模型不可用时执行面保持确定性基线。
4. 比较恢复与隔离候选，给出故障注入、恢复时间、资源压力和回退验证，标注未测风险。

## 交付与完成判据

输出需求映射、职责/接口、适用假设、方案对比、基线合规结论、验证方法和开放问题。每项重要决定有证据或标 Proposed；每项验收有明确判据或 TBD；未运行测试不得标通过。按任务选用本地模板：
- `references/templates/HLD.md`
- `references/templates/AVP.md`
- `references/templates/ADR.md`

## Linux 应用兼容增量

涉及 LAC 时，区分进程退出、物理停止、引用退休和逻辑 UNKNOWN；组合写入受理后丢回复、信号、退出、额度耗尽及 OFF，保留原键、冻结数据、保管者与恢复供给；将相关设计、直接依赖和阶段退出判据写入适用模板，未批准选择保持 Proposed。
