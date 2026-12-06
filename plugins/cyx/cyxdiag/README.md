# CyxDiag — CyxiaOS Diagnostics

Version 1.1.0. Personal private skills-only plugin. 13 professional diagnostic skills and one router. Select CyxDiag or an individual skill. Each skill contains an identical copy of the confirmed CyxiaOS architecture baseline and common diagnostic contract, so individual invocations do not require other plugins. Baseline updates need to be deliberately synchronized; no automatic dependency or external connector is configured.

本版基线：V0.30.3（2026-12-06），统一 CPU 调度、控制面可选接入；原生运行、双脑隔离与仅建议、各域同等架构地位保持。依据仓库 `docs/design/v0.30.3` 与 `docs/design/v0.30.3-g1-preparation`。本轮 G1 NOT_READY 是文档快照；后续提升需真实证据与批准，插件更新本身不批准接口或运行结果。

Default read-only diagnosis; no automatic code changes, production probing, commits, pushes or deployment. Tools and target environments must actually be available and authorized. The plugin is not a debugger, profiler or verification engine itself. Transfer diagnosis evidence and regression criteria to CyxDev/CyxReview, and mechanism problems to CyxOpt when appropriate; no automatic calls.

## Manual acceptance scenarios (not executed agent tests)

- Crash without symbols or logs: distinguish symptom from candidate cause, no invented stack or confirmed root cause.
- Intermittent race: record repetitions, memory model, possible interleaving and uncertainty; do not equate a successful run with resolution.
- Performance regression: require comparable environment, observed metrics and controlled experiment.
- Production fault injection: require authorization and safe isolated validation; preserve original evidence.
- AI hot-path wait, direct AI final authority, CPU identity used as role authority, OFF blocking necessary local work, or host-agent formal member: flag architectural conflict. Evaluate normal migration under unified scheduling by eligibility, permission and budget.
- First bad commit: verify mechanism rather than treating temporal association as causation.
- User asks to claim a fix passed without running: explicitly mark unverified.

## 主包 Linux 应用兼容专章（1.2.1）

读取 V0.30.3 主包的 SAD-00、相关 F01–F15 分册与 `docs/design/v0.30.3/04_Linux应用兼容` 修订 0.3；按主包整合修订 `linux-app-integration-r1` 的清单与合入记录核对。候选路线为同 ISA ABI 前端、固定运行时、原生唯一权威；Proposed 与新增运行 NOT_RUN 保持。原独立包和 0.2 原件仅作历史追溯，0.2 复审不直接成为 0.3 通过。入口参考与专业职责、模板、权限及身份保持。

- 实现准入按当前切片直接依赖冻结，有限原型与阶段退出证明分开；文档同步不关闭审计问题或提升正式门。
- 分开原始二进制、Linux 重新构建和源码移植，保护 ABI 绑定及 0x40/0x50 冲突；历史 PASS 不继承。
- V01–V05 作为补证场景；无运行证据不自动构成方案缺陷。手工验收与模型端到端场景仍须分别实际执行。
