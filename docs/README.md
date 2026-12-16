# CyxiaOS 文档

## V0.30.3 开发设计

[融合设计目录](design/v0.30.3/README.md) · [总体架构](design/v0.30.3/01_总体架构设计.md) · [分册与接口](design/v0.30.3/02_架构决策与接口契约.md) · [需求与验收](design/v0.30.3/03_需求与验收追溯矩阵.md) · [实施与未决事项](design/v0.30.3/04_实施阶段与开放事项.md)

统一 CPU 调度与控制面可选接入已确认。其余新增契约保持 Proposed，G0 为 REVIEW_PENDING，G1 为 NOT_READY。正式 MODEL_CHECK 与运行门禁未提升。

### 实施记录

- V0.30.3 Chromium 第七批实现：copy/table 窗口 L3 日常只读，通过每 CPU 的正常／桥接／维护三根完成单槽更新与撤窗，补齐维护状态异常终止；8 槽新增 128 KiB，VM grant 与目标运行状态保持。 [当前实施记录](implementation/v0303-chromium-window-maintenance.md) · [上一批固定表封存](implementation/v0303-chromium-fixed-tables.md) · [移植入口](../ports/chromium/README.md)
- 现行设计、验收基线与[旧版归档](archive/design/README.md)。 [设计文档](design/README.md)
- 构建、实施和验证记录。 [实施记录](implementation/) · [V0.17 历史实施路线](implementation/CyxiaOS-code-implementation-plan.md) · [COSMIC 移植计划](implementation/CyxiaOS-COSMIC-port-plan.md)
- 版本变更和逐项验收状态。 [版本说明](releases/) · [V0.20](releases/v0.20.md)
- 分阶段任务及执行计划。 [实施计划](superpowers/plans/)
- 架构审核的轮次记录、结论和冻结输入。历史台账保留取证时的路径和摘要。 [审核报告](architecture-review/CyxiaOS-architecture-review-report.md) · [轮次基线](architecture-review/baselines/)
- 可在本地浏览器打开的设计原型、截图和验证记录。 [全系统原型](prototypes/CyxiaOS-system-prototype.html) · [学习原型](prototypes/CyxiaOS-learning-prototype.html) · [原型资料](prototypes/)
