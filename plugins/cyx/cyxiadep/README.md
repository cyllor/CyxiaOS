# CyxOpt — CyxiaOS Algorithm Engineering

Version 1.1.0. Private, skills-only development plugin. The plugin adds workflow instructions and shared architectural reference material, not a running kernel, external MCP services, third-party connectors, or a verification engine. Actual tests and proofs depend on available tools, repository and hardware.

本版基线：V0.30.3（2026-12-06），统一 CPU 调度、控制面可选接入；原生运行、双脑隔离与仅建议、各域同等架构地位保持。依据仓库 `docs/design/v0.30.3` 与 `docs/design/v0.30.3/contracts/g1`。本轮 G1 NOT_READY 是文档快照；后续提升需真实证据与批准，插件更新本身不批准接口或运行结果。

Select CyxOpt and describe a task, or select a specific skill. Each skill includes the same architecture baseline and engineering contract for independent invocation. The baseline records confirmed constraints; all remaining technical selections are proposals unless explicitly approved.

## Validation scenarios (manual acceptance, not executed agent tests)

- Request a control-plane resource change: evaluate unified CPU scheduling, eligibility, subject budget and optional attachment; CPU placement does not grant authority and migration must not reset accounting.
- Request direct AI policy execution or safety AI final authorization: reject architecture conflict, propose independent deterministic checks.
- Request Android-hosted formal cluster node: flag native-only constraint.
- Request only CPU, VM and log filesystem be primary AI domains: flag unequal standing.
- Request synchronous model decisions in execution hot path: propose asynchronous validated policies and deterministic baseline.
- Request benchmark numbers or a proof without execution/evidence: label estimates or unverified status explicitly.
- Request code implementation with unknown repository or target ISA: do not invent repo or ISA; offer reference implementation and assumptions.

## 主包 Linux 应用兼容专章（1.2.1）

读取 `docs/design/v0.30.3/README.md` 指向的总体架构、相关分册以及 `docs/design/v0.30.3/verification/lac/verification_plan.json`。兼容修订 0.3 沿用同 ISA ABI 前端、固定运行时与原生唯一权威。Proposed 和新增运行 NOT_RUN 保持，旧审计只适用于原对象。

- 实现准入按当前切片直接依赖冻结，有限原型与阶段退出证明分开；文档同步不关闭审计问题或提升正式门。
- 分开原始二进制、Linux 重新构建和源码移植，保护 ABI 绑定及 0x40/0x50 冲突；历史 PASS 不继承。
- V01–V05 作为补证场景；无运行证据不自动构成方案缺陷。手工验收与模型端到端场景仍须分别实际执行。
