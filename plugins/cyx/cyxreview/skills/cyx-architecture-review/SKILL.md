---
name: cyx-architecture-review
description: "Use for reviewing CyxiaOS architecture conformance in source, module boundaries, native heterogeneous clusters, AI control-plane integration, or cross-ISA portability."
---

# 架构合规与跨平台审核

每次调用先读取本目录 `references/architecture-baseline.md` 和 `references/review-contract.md`。二者是本技能必须遵守的独立基线和审核契约。

阅读 `references/domain-checklists.md` 中架构域。逐条核对架构基线 A01–A06，建立规则→代码/配置→实际行为→证据→结论映射；每项为符合（限审查范围）、不符合、待验证或不适用并说明原因。重点追踪 AI 双脑与执行面权限、CPU 核绑定、异步策略校验、原生集群成员身份、架构/平台适配。未确认的接口/ISA/协议不得预设；若规范冲突，引用证据、登记待决策项，不擅自定案。审核结论与候选架构修复分离。

## Linux 应用兼容增量

涉及 LAC 时，审查同 ISA 前端、固定运行时、原生后端的依赖方向，确认原生调度/页/文件/授权/账本唯一权威和 OFF 新业务能力；把 F02–F05 等扩展、原生旧 ABI 保护与 Proposed 状态分开核对。
