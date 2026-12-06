# CyxAudit — CyxiaOS Architecture Audit

版本 1.1.0。个人私有技能型架构审核插件。包含 16 项专业技能、1 项统一入口和 6 类标准 Markdown 审核模板。

本版基线：V0.30.3（2026-12-06），统一 CPU 调度、控制面可选接入；原生运行、双脑隔离与仅建议、各域同等架构地位保持。依据仓库 `docs/design/v0.30.3` 与 `docs/design/v0.30.3-g1-preparation`。本轮 G1 NOT_READY 是文档快照；后续提升需真实证据与批准，插件更新本身不批准接口或运行结果。

选择 CyxAudit 并提供架构文档、范围与阶段；也可直接选择专业技能。方案、实现和运行验证各自要求相应证据。每个技能自带一致的基线与审核契约，不依赖其他插件或外部服务。

基线来源：用户确认的 V0.30.3 方向与版本化项目文档；共用基线 SHA-256：`174aaff25858c9f185b37d4973f68dd6ba655a2d519424572c0e0946758469c8`。已确认新版取代旧快照，无需重复批准；其余状态依对应版本证据与批准记录。

## 专业技能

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

## 文档模板

- 架构审核报告
- 架构合规矩阵
- 需求—设计—接口—验证追踪矩阵
- 风险与问题登记表
- 验证缺口与补充验证计划
- 整改与复审记录

## 能力边界

插件提供审核工作流和模板；不自带编译器、调试器、形式验证引擎或独立认证。审核建议不等同正式批准，实际执行取决于授权资料和可用工具。已证实问题、待验证风险和改进建议分开；验证执行状态据实记录。

## 主包 Linux 应用兼容专章（1.2.1）

读取 V0.30.3 主包的 SAD-00、相关 F01–F15 分册与 `docs/design/v0.30.3/04_Linux应用兼容` 修订 0.3；按主包整合修订 `linux-app-integration-r1` 的清单与合入记录核对。候选路线为同 ISA ABI 前端、固定运行时、原生唯一权威；Proposed 与新增运行 NOT_RUN 保持。原独立包和 0.2 原件仅作历史追溯，0.2 复审不直接成为 0.3 通过。入口参考与专业职责、模板、权限及身份保持。

- 实现准入按当前切片直接依赖冻结，有限原型与阶段退出证明分开；文档同步不关闭审计问题或提升正式门。
- 分开原始二进制、Linux 重新构建和源码移植，保护 ABI 绑定及 0x40/0x50 冲突；历史 PASS 不继承。
- V01–V05 作为补证场景；无运行证据不自动构成方案缺陷。手工验收与模型端到端场景仍须分别实际执行。
