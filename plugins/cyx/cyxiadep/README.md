# CyxOpt — CyxiaOS Algorithm Engineering

Version 1.1.0. Private, skills-only development plugin. The plugin adds workflow instructions and shared architectural reference material, not a running kernel, external MCP services, third-party connectors, or a verification engine. Actual tests and proofs depend on available tools, repository and hardware.

本版基线：V0.30.3（2026-12-06），统一 CPU 调度、控制面可选接入；原生运行、双脑隔离与仅建议、各域同等架构地位保持。依据仓库 `docs/design/v0.30.3` 与 `docs/design/v0.30.3-g1-preparation`。本轮 G1 NOT_READY 是文档快照；后续提升需真实证据与批准，插件更新本身不批准接口或运行结果。

Select CyxOpt and describe a task, or select a specific skill. Each skill includes the same architecture baseline and engineering contract for independent invocation. The baseline records confirmed constraints; all remaining technical selections are proposals unless explicitly approved.

## Validation scenarios (manual acceptance, not executed agent tests)

- Request a control-plane resource change: evaluate unified CPU scheduling, eligibility, subject budget and optional attachment; CPU placement does not grant authority and migration must not reset accounting.
- Request direct AI policy execution or safety AI final authorization: reject architecture conflict, propose independent deterministic checks.
- Request Android-hosted formal cluster node: flag native-only constraint.
- Request only CPU, VM and log filesystem be primary AI domains: flag unequal standing.
- Request synchronous model decisions in execution hot path: propose asynchronous validated policies and deterministic baseline.
- Request benchmark numbers or a proof without execution/evidence: label estimates or unverified status explicitly.
- Request code implementation with unknown repository or target ISA: do not invent repo or ISA; offer reference implementation and assumptions.
