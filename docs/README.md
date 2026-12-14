# CyxiaOS 文档

- V0.30.3 重构当前实施与 CyxAudit 复核：按 11 个工作包、18 组 RF 候选验证推进有界切片。四项原建议已有合同与映射补充，生产 VA/ASLR 条件风险及各切片运行出口分别跟踪；默认原生 RT 与候选模型的真实入口见 [当前重构索引](design/v0.30.3-refactoring/README.md)。[R1 固定原件](design/v0.30.3-refactoring/r1/README.md) 保留历史身份与状态。
- V0.30.3 完整设计与 G1 准备：统一 CPU 调度、控制面可选接入；G1 `NOT_READY`，正式运行 `NOT_RUN`。 [完整设计](design/v0.30.3/README_设计文档索引.md) · [契约与验证准备](design/v0.30.3-g1-preparation/README_G1准备索引.md) · [首次同步记录](implementation/v0303-design-skills-ci-sync.md) · [准备检查 CI](../.github/workflows/v0303-preparation.yml)
- V0.30.3 主包已纳入 Linux 应用兼容修订 0.3：专章与分册、治理材料和合订本同步；设计准入与运行退出分开，0.1/0.2 历史对象保留。`Proposed`，新增兼容运行 `NOT_RUN`。 [当前专章](design/v0.30.3/04_Linux应用兼容/README.md) · [主包合入与复现](implementation/v0303-linux-compatibility-integration.md) · [集成前 0.2 快照](design/v0.30.3-linux-app-compatibility/README.md)
- V0.30.3 浏览器移植修订 0.2：Chromium 源码移植与原生沙箱候选，落实五项关键适配契约、28 项需求/验证组；配置 `UNBOUND`，运行 `NOT_RUN`。 [浏览器专章](design/v0.30.3/05_浏览器移植/README.md) · [设计响应与同步复现](implementation/v0303-browser-port-integration.md)
- V0.30.3 Chromium 第七批实现：copy/table 窗口 L3 日常只读，通过每 CPU 的正常／桥接／维护三根完成单槽更新与撤窗，补齐维护状态异常终止；8 槽新增 128 KiB，VM grant 与目标运行状态保持。 [当前实施记录](implementation/v0303-chromium-window-maintenance.md) · [上一批固定表封存](implementation/v0303-chromium-fixed-tables.md) · [移植入口](../ports/chromium/README.md)
- 最新设计草案、当前验收基线和历史设计。 [设计文档](design/README.md)
- 构建、实施和验证记录。 [实施记录](implementation/) · [V0.17 历史实施路线](implementation/CyxiaOS-code-implementation-plan.md) · [COSMIC 移植计划](implementation/CyxiaOS-COSMIC-port-plan.md)
- 版本变更和逐项验收状态。 [版本说明](releases/) · [V0.20](releases/v0.20.md)
- 分阶段任务及执行计划。 [实施计划](superpowers/plans/)
- 架构审核的轮次记录、结论和冻结输入。历史台账保留取证时的路径和摘要。 [审核报告](architecture-review/CyxiaOS-architecture-review-report.md) · [轮次基线](architecture-review/baselines/)
- 可在本地浏览器打开的设计原型、截图和验证记录。 [全系统原型](prototypes/CyxiaOS-system-prototype.html) · [学习原型](prototypes/CyxiaOS-learning-prototype.html) · [原型资料](prototypes/)
