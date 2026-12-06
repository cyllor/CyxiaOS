---
name: architecture-governance
description: "Use when researching system mechanisms, comparing architecture options, drafting architecture decisions or checking consistency against CyxiaOS design constraints."
---

# 架构治理、技术调研与一致性审查

先阅读本技能目录的 `references/architecture-baseline.md`。适用任务同时遵守其中所有架构基线和通用工程契约。按基线的版本规则采用已确认的新规范；仅对尚未解决的冲突报告双方证据与待决策状态，不重复询问已经确认的方向。

## 工作步骤

1. 将来源分类为已确认架构规范、真实仓库证据、外部一手技术资料、推导和未确认假设；外部资料优先官方规范/论文/源码，记录版本/链接，禁止捏造引用。
2. 按接口、职责、权限、数据流、故障处理、资源预算、可移植性、验证能力建立评审矩阵。架构上所有基础机制、资源执行子系统、系统服务同等 AI 接入地位。
3. 对每个方案逐条核对原生成员、统一 CPU 调度、控制面可选接入、运营/安全双脑隔离、非 AI 确定性最终裁决、热路径不等待模型。用最新已确认的版本化规范判断符合性；已被用户确认取代的旧约束登记为历史，不重复要求决策。
4. 比较至少一个替代方案和不变更基线，写出收益、成本、风险、迁移/回退条件。未经明确确认不把候选设计变为系统既定决策。
5. 输出架构决策记录：背景、约束、候选、建议、证据、未决问题、影响范围、验证计划；需要改代码时进入实现技能。

## Linux 应用兼容增量

涉及 LAC 时，维护 LAC 独立 Proposed/NOT_RUN 与原生已确认方向的边界；检查 L0–L6 证据生产/消费无环，LAC-AUD-001 修订独立复审。支持矩阵、运行门与 ADR 审批分开，历史 PASS 不传播到新字节或配置。
