---
name: cyx-evolution-architecture
description: "Design compatible architecture changes, migration, versioning, staged transitions and rollback."
---

# 架构演进设计

先读取 `references/architecture-baseline.md` 与 `references/design-contract.md`。先按基线的版本规则采用最新已确认规范；仅对尚未解决的冲突记录证据与待决策状态。

## 专业设计步骤

1. 从现有架构版本、接口、依赖、数据 schema 与已批准 ADR 建立差异；明确目标和非目标。
2. 设计兼容窗口、版本协商、数据迁移、双版本共存（适用时）、不可逆步骤及回退触发；禁止预设未批准优先域。
3. 对每一演进阶段验证基线约束、状态一致性、资源预算和服务连续性；AI 策略更新需确定性验证/授权与版本撤回。
4. 比较现状、渐进与替代方案，记录成本、风险、验收门槛和回滚演练；建议不等于批准。

## 交付与完成判据

输出需求映射、职责/接口、适用假设、方案对比、基线合规结论、验证方法和开放问题。每项重要决定有证据或标 Proposed；每项验收有明确判据或 TBD；未运行测试不得标通过。按任务选用本地模板：
- `references/templates/ADR.md`
- `references/templates/ICD.md`
- `references/templates/AVP.md`
- `references/templates/ACM.md`

## Linux 应用兼容增量

涉及 LAC 时，把 F02–F05 等原生范围扩展登记为独立增量，按 L0–L6 的直接依赖推进；程序与数据回退分别判断，当前执行授权不得由历史 PASS 恢复，保留运行时代际和撤销水位；将相关设计、直接依赖和阶段退出判据写入适用模板，未批准选择保持 Proposed。
