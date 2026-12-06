---
name: cyxarch
description: "Use when CyxArch is selected or when designing, documenting, comparing, evolving or governing CyxiaOS architecture."
---

# CyxArch 统一入口

先读取 `references/architecture-baseline.md` 和 `references/design-contract.md`；严格区分已确认的约束和候选决定。

## 选择专业领域

| 主题 | 技能 |
|---|---|
| 总体架构设计 | cyx-overall-architecture |
| 内核架构设计 | cyx-kernel-architecture |
| 硬件抽象架构 | cyx-hal-architecture |
| 资源管理架构 | cyx-resource-architecture |
| 系统服务架构 | cyx-service-architecture |
| 分布式架构 | cyx-distributed-architecture |
| AI 系统架构 | cyx-ai-architecture |
| 安全架构 | cyx-security-architecture |
| 通信架构 | cyx-communication-architecture |
| 数据架构 | cyx-data-architecture |
| 高可靠架构 | cyx-reliability-architecture |
| 实时与性能架构 | cyx-realtime-performance-architecture |
| 接口与契约设计 | cyx-interface-architecture |
| 可观测性架构 | cyx-observability-architecture |
| 架构演进设计 | cyx-evolution-architecture |
| 架构治理 | cyx-architecture-governance |

按用户任务读取对应技能（可用时）；若仅入口可用，使用设计契约并按任务补充具体的组件、接口、资源预算、故障、信任边界与不变量。不强制调用外部插件。

## 工作流

1. 收集已批准规范和真实证据，明确范围、目标、负载、平台、质量属性、约束和未决事项。
2. 建立系统/子系统架构视图与接口；检查依赖方向、权限、资源预算、异常行为和统一基线。
3. 比较候选及现状；硬约束不合规的方案不得推荐为合规；技术选择状态默认 Proposed。
4. 对需求建立设计与验证映射、迁移回退方案及残余风险。
5. 按用户要求采用下列本地模板，未请求完整文档时用简明设计结论即可。

## 标准文档模板

- `references/templates/SAD.md` — System Architecture Description — 系统架构设计文档
- `references/templates/HLD.md` — High-Level Design — 高层设计文档
- `references/templates/LLD.md` — Low-Level Design — 详细设计文档
- `references/templates/ADR.md` — Architecture Decision Record — 架构决策记录
- `references/templates/ICD.md` — Interface Control Document — 接口控制文档
- `references/templates/TM.md` — Threat Model — 威胁模型
- `references/templates/AVP.md` — Architecture Verification Plan — 架构验证计划
- `references/templates/ACM.md` — Architecture Compliance Matrix — 架构合规矩阵

## 交接

CyxOpt 接收算法/机制约束；CyxDev 接收经确认规范、ICD、验收与待决策条件；CyxReview 接收基线、ADR、代码与验证映射；CyxDiag 接收故障模型、可观测接口及运行不变量。所有交接由用户控制。

## Linux 应用兼容增量

涉及 Linux 应用兼容、运行时、ABI 或对应迁移/审核/验证时，读取本目录 `references/linux-app-compatibility.md`。把候选能力映射到现有分册与 ADR，给出 ABI/权限/资源职责、切片准入和阶段退出的无环依赖；所有设计选择仍按实际批准记录定状态。
