---
name: cyxaudit
description: "Use when CyxAudit is selected or when auditing CyxiaOS architecture proposals, architecture changes, design documents, ADRs, implementation conformance, or architecture verification evidence."
---

# CyxAudit 统一架构审核入口

每次调用先完整读取本目录 `references/architecture-baseline.md` 和 `references/audit-contract.md`。按方案、实现一致性或运行验证阶段审查；结论限定于实际版本和覆盖范围。

## 工作步骤

1. 从提供的材料锁定对象、阶段、版本、范围和审核目标，建立来源与证据索引。辨别设计承诺、实际实现和运行验证，不把未执行当通过。
2. 对照统一基线及已确认需求识别硬约束和开放决定；检查 SAD/HLD/LLD、ADR、ICD、TM、AVP、ACM 之间的矛盾及缺口。
3. 按下表选择专业技能；只有本入口可用时，读取 `references/domain-checklists.md` 的适用领域并完成检查。独立领域可分工，汇总时复核证据和合并同根因问题。
4. 分别判断符合性、证据状态、严重程度和验证执行状态，按阻断项、其他发现、待验证风险、建议排序。每项发现都有可追溯位置、成立条件和复审判据。
5. 输出阶段适用的审核建议、覆盖矩阵、验证缺口和残余风险。复审时按原问题编号核对新证据和回归影响，不代替用户批准 ADR 或接受风险。

## 专业技能路由

| 领域 | 技能 |
|---|---|
| 总体架构审核 | cyx-overall-audit |
| 内核架构审核 | cyx-kernel-audit |
| 硬件抽象架构审核 | cyx-hal-audit |
| 资源管理架构审核 | cyx-resource-audit |
| 系统服务架构审核 | cyx-service-audit |
| 分布式架构审核 | cyx-distributed-audit |
| AI 系统架构审核 | cyx-ai-audit |
| 安全架构审核 | cyx-security-audit |
| 通信架构审核 | cyx-communication-audit |
| 数据架构审核 | cyx-data-audit |
| 高可靠架构审核 | cyx-reliability-audit |
| 实时与性能架构审核 | cyx-realtime-performance-audit |
| 接口与契约审核 | cyx-interface-audit |
| 可观测性架构审核 | cyx-observability-audit |
| 架构演进审核 | cyx-evolution-audit |
| 架构决策与验证审核 | cyx-decision-verification-audit |

## 标准审核模板

需要正式报告、矩阵或复审记录时，选择下列本地模板；简单问题可按审核契约给出简要结论。

- `references/templates/architecture-audit-report.md` — 架构审核报告
- `references/templates/architecture-compliance-matrix.md` — 架构合规矩阵
- `references/templates/traceability-matrix.md` — 需求—设计—接口—验证追踪矩阵
- `references/templates/findings-register.md` — 风险与问题登记表
- `references/templates/verification-gap-plan.md` — 验证缺口与补充验证计划
- `references/templates/remediation-recheck.md` — 整改与复审记录

## 角色边界

CyxArch 负责架构设计，CyxOpt 负责算法机制与优化，CyxDev 负责实现，CyxReview 负责代码审核，CyxDiag 提供故障诊断。CyxAudit 可独立审核系统结构和设计主张，按需形成交接材料；不要求安装或自动调用其他插件。

## Linux 应用兼容增量

涉及 Linux 应用兼容、运行时、ABI 或对应迁移/审核/验证时，读取本目录 `references/linux-app-compatibility.md`。先区分方案、实现与运行阶段，再核对冻结和产证依赖。审计补证场景不预判缺陷；LAC-AUD-001 依修订后的静态证据单独复审，运行证明继续独立保留。
