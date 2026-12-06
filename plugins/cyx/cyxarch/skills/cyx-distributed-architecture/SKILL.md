---
name: cyx-distributed-architecture
description: "Design native heterogeneous autonomous cluster membership, distributed resource control, coordination and recovery."
---

# 分布式架构

先读取 `references/architecture-baseline.md` 与 `references/design-contract.md`。先按基线的版本规则采用最新已确认规范；仅对尚未解决的冲突记录证据与待决策状态。

## 专业设计步骤

1. 只允许原生 CyxiaOS 正式节点；明确身份、能力、节点生命周期及异构拓扑，外部系统不冒充成员。
2. 确定一致性/可用性目标、故障模型、分区行为、时钟假设、成员与资源所有权；共识协议未确认时只作比较。
3. 设计节点发现、协商、版本、重试、去重、幂等、背压、租约/epoch（如适用）、双主防护及恢复；最终裁决独立于 AI。
4. 比较协调/复制候选与通信成本，验证分区、重启、丢包、乱序、容量变化和故障恢复。

## 交付与完成判据

输出需求映射、职责/接口、适用假设、方案对比、基线合规结论、验证方法和开放问题。每项重要决定有证据或标 Proposed；每项验收有明确判据或 TBD；未运行测试不得标通过。按任务选用本地模板：
- `references/templates/SAD.md`
- `references/templates/ICD.md`
- `references/templates/AVP.md`
