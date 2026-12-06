---
name: cyx-architecture-governance
description: "Govern ADRs, technical choices, architecture compliance, traceability and design verification."
---

# 架构治理

先读取 `references/architecture-baseline.md` 与 `references/design-contract.md`。先按基线的版本规则采用最新已确认规范；仅对尚未解决的冲突记录证据与待决策状态。

## 专业设计步骤

1. 建立约束与需求登记、决策状态、责任方、版本及证据索引；标出冲突和未决项。
2. 逐条将设计及真实仓库证据映射到基线；采用 Compliant/Non-compliant/Unverified/N/A，硬约束冲突明确阻断。
3. 比较现状和候选技术，记录适用条件、权衡、迁移/回退；只有明确批准可将 ADR 标 Accepted。
4. 建立需求—架构—接口—验证追踪，列风险、验证缺口、重新评审触发及交接信息。

## 交付与完成判据

输出需求映射、职责/接口、适用假设、方案对比、基线合规结论、验证方法和开放问题。每项重要决定有证据或标 Proposed；每项验收有明确判据或 TBD；未运行测试不得标通过。按任务选用本地模板：
- `references/templates/ADR.md`
- `references/templates/ACM.md`
- `references/templates/AVP.md`
- `references/templates/SAD.md`

## Linux 应用兼容增量

涉及 LAC 时，分开已确认方向、LA-ADR 提案、实现状态与运行证据；建立切片冻结、证据生产阶段、退出消费阶段的无环映射，不用 skills/CI 文档成功提升正式门或自动关闭 LAC-AUD-001；将相关设计、直接依赖和阶段退出判据写入适用模板，未批准选择保持 Proposed。
