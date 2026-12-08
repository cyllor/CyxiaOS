# CyxiaOS 文档

- V0.30.3 完整设计与 G1 准备：统一 CPU 调度、控制面可选接入；G1 `NOT_READY`，正式运行 `NOT_RUN`。 [完整设计](design/v0.30.3/README_设计文档索引.md) · [契约与验证准备](design/v0.30.3-g1-preparation/README_G1准备索引.md) · [首次同步记录](implementation/v0303-design-skills-ci-sync.md) · [准备检查 CI](../.github/workflows/v0303-preparation.yml)
- V0.30.3 主包已纳入 Linux 应用兼容修订 0.3：专章与分册、治理材料和合订本同步；设计准入与运行退出分开，0.1/0.2 历史对象保留。`Proposed`，新增兼容运行 `NOT_RUN`。 [当前专章](design/v0.30.3/04_Linux应用兼容/README.md) · [主包合入与复现](implementation/v0303-linux-compatibility-integration.md) · [集成前 0.2 快照](design/v0.30.3-linux-app-compatibility/README.md)
- V0.30.3 浏览器移植修订 0.2：Chromium 源码移植与原生沙箱候选，落实五项关键适配契约、28 项需求/验证组；配置 `UNBOUND`，运行 `NOT_RUN`。 [浏览器专章](design/v0.30.3/05_浏览器移植/README.md) · [设计响应与同步复现](implementation/v0303-browser-port-integration.md)
- V0.30.3 Chromium 第六批实现：业务固定五表封存、根表窗口编辑和窗口祖先校验；已接入默认、显式 2 GiB 与 KASLR 编译分支，并显式构建诊断所需 Echo 输入，8 页 VM grant 保持，目标运行 `NOT_RUN`。 [当前实施记录](implementation/v0303-chromium-fixed-tables.md) · [上一批多级表记录](implementation/v0303-chromium-demand-tables.md) · [移植入口](../ports/chromium/README.md)
- 最新设计草案、当前验收基线和历史设计。 [设计文档](design/README.md)
- 构建、实施和验证记录。 [实施记录](implementation/) · [V0.17 历史实施路线](implementation/CyxiaOS-code-implementation-plan.md) · [COSMIC 移植计划](implementation/CyxiaOS-COSMIC-port-plan.md)
- 版本变更和逐项验收状态。 [版本说明](releases/) · [V0.20](releases/v0.20.md)
- 分阶段任务及执行计划。 [实施计划](superpowers/plans/)
- 架构审核的轮次记录、结论和冻结输入。历史台账保留取证时的路径和摘要。 [审核报告](architecture-review/CyxiaOS-architecture-review-report.md) · [轮次基线](architecture-review/baselines/)
- 可在本地浏览器打开的设计原型、截图和验证记录。 [全系统原型](prototypes/CyxiaOS-system-prototype.html) · [学习原型](prototypes/CyxiaOS-learning-prototype.html) · [原型资料](prototypes/)
